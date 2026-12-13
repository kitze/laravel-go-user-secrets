package usersecrets_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-user-secrets"
)

const (
	testHexKeyPrimary = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	testHexKeyOld     = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0"
)

// Verifies byte-for-byte HKDF-SHA256 derivation and v1.<iv>.<tag>.<ciphertext>
// AES-256-GCM compatibility against real test vectors from laravel-rust-user-secrets
// (src/secret_box.rs) and ZTS Node.js secret-box.ts.
func TestMatchesRustAndZTSNodeVectorsByteForByte(t *testing.T) {
	t.Parallel()

	// Vector 1: HKDF-SHA256 derived from BETTER_AUTH_SECRET (exact vector from laravel-rust-user-secrets/src/secret_box.rs).
	const (
		secret             = "better-auth-test-secret-do-not-use-in-prod"
		expectedDerivedHex = "45404c509315d3b641c1b21712b9f3fe6a2b38a1ca8530cd7db0fdba3f912325"
		plain              = "sk-proj-zts-cross-compat-test-1234"
		rustAndNodeSealed  = "v1.AAECAwQFBgcICQoL._-r71AtyhHhPsQaLI-ea2g.z0RjE_3kDG6t7zb2pgF5VnG7NYTOL5W2d5FVJ0Phid1N3A"
	)
	iv := [usersecrets.IVBytes]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}

	derived, err := usersecrets.DeriveHKDFKey(secret)
	if err != nil {
		t.Fatalf("DeriveHKDFKey: %v", err)
	}
	if got := hex.EncodeToString(derived[:]); got != expectedDerivedHex {
		t.Fatalf("HKDF mismatch: got %s, want %s", got, expectedDerivedHex)
	}

	// Deterministic seal from Go must match Rust & Node.js byte-for-byte.
	goSealed, err := usersecrets.SealWithIV(derived, iv, plain)
	if err != nil {
		t.Fatalf("SealWithIV: %v", err)
	}
	if goSealed != rustAndNodeSealed {
		t.Fatalf("sealed envelope mismatch:\n got: %s\nwant: %s", goSealed, rustAndNodeSealed)
	}

	// SecretBox from HKDF secret decrypts Rust/Node sealed envelope directly.
	boxFromHKDF, err := usersecrets.NewSecretBoxFromHKDF(secret)
	if err != nil {
		t.Fatalf("NewSecretBoxFromHKDF: %v", err)
	}
	gotPlain, err := boxFromHKDF.Decrypt(rustAndNodeSealed)
	if err != nil {
		t.Fatalf("Decrypt(rustAndNodeSealed): %v", err)
	}
	if gotPlain != plain {
		t.Fatalf("decrypted plaintext = %q, want %q", gotPlain, plain)
	}

	// Vector 2: Raw 32-byte key vector from laravel-rust-user-secrets/src/secret_box.rs.
	const (
		rawKeyHex         = "0707070707070707070707070707070707070707070707070707070707070707"
		plain2            = "sk-test-secret"
		rustAndNodeRawVec = "v1.AAECAwQFBgcICQoL.yfmnH5JxgZUT9stnzplZlw.a-rEBHh6rWQE14buhyw"
	)
	decoded, err := usersecrets.DecodeConfiguredKey(rawKeyHex)
	if err != nil {
		t.Fatalf("DecodeConfiguredKey: %v", err)
	}
	for i, b := range decoded {
		if b != 7 {
			t.Fatalf("decoded[%d] = %d, want 7", i, b)
		}
	}
	goRawSealed, err := usersecrets.SealWithIV(decoded, iv, plain2)
	if err != nil {
		t.Fatalf("SealWithIV raw: %v", err)
	}
	if goRawSealed != rustAndNodeRawVec {
		t.Fatalf("raw sealed mismatch:\n got: %s\nwant: %s", goRawSealed, rustAndNodeRawVec)
	}
	rawBox := usersecrets.NewSecretBox(decoded)
	gotPlain2, err := rawBox.Decrypt(rustAndNodeRawVec)
	if err != nil {
		t.Fatalf("Decrypt raw vector: %v", err)
	}
	if gotPlain2 != plain2 {
		t.Fatalf("got %q, want %q", gotPlain2, plain2)
	}
}

func TestSecretBoxRoundtripTamperMalformedAndRedaction(t *testing.T) {
	t.Parallel()

	key, err := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	if err != nil {
		t.Fatalf("DecodeConfiguredKey: %v", err)
	}
	box := usersecrets.NewSecretBox(key)

	s1, err := box.Encrypt("sk-live-secret-9999")
	if err != nil {
		t.Fatalf("Encrypt 1: %v", err)
	}
	s2, err := box.Encrypt("sk-live-secret-9999")
	if err != nil {
		t.Fatalf("Encrypt 2: %v", err)
	}
	if s1 == s2 {
		t.Fatalf("expected distinct random IV per encryption, got identical %q", s1)
	}
	if !strings.HasPrefix(s1, "v1.") || len(strings.Split(s1, ".")) != 4 {
		t.Fatalf("unexpected envelope shape: %q", s1)
	}

	plain, err := box.Decrypt(s1)
	if err != nil || plain != "sk-live-secret-9999" {
		t.Fatalf("Decrypt = (%q, %v), want (%q, nil)", plain, err, "sk-live-secret-9999")
	}

	// Tampered ciphertext fails authentication.
	parts := strings.Split(s1, ".")
	rep := "A"
	if parts[3][0] == 'A' {
		rep = "B"
	}
	parts[3] = rep + parts[3][1:]
	if _, err := box.Decrypt(strings.Join(parts, ".")); !errors.Is(err, usersecrets.ErrAuthentication) {
		t.Fatalf("tampered decrypt err = %v, want ErrAuthentication", err)
	}

	// Wrong key fails authentication.
	var wrongKey [32]byte
	for i := range wrongKey {
		wrongKey[i] = 9
	}
	wrongBox := usersecrets.NewSecretBox(wrongKey)
	if _, err := wrongBox.Decrypt(s1); !errors.Is(err, usersecrets.ErrAuthentication) {
		t.Fatalf("wrong key decrypt err = %v, want ErrAuthentication", err)
	}

	// Malformed envelopes return ErrFormat with HTTP 422.
	for _, bad := range []string{"", "v2.a.b.c", "v1.a.b", "v1.a.b.c.d", "v1..b.c", "v1.!!!.b.c"} {
		_, err := box.Decrypt(bad)
		if !errors.Is(err, usersecrets.ErrFormat) {
			t.Fatalf("Decrypt(%q) err = %v, want ErrFormat", bad, err)
		}
		var uErr *usersecrets.Error
		if !errors.As(err, &uErr) || uErr.StatusCode() != http.StatusUnprocessableEntity {
			t.Fatalf("Decrypt(%q) status = %v, want 422", bad, err)
		}
	}

	// Laravel base64: prefix key decoding.
	b64Key, err := usersecrets.DecodeConfiguredKey("base64:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=")
	if err != nil {
		t.Fatalf("DecodeConfiguredKey base64: %v", err)
	}
	for i, b := range b64Key {
		if b != 7 {
			t.Fatalf("b64Key[%d] = %d, want 7", i, b)
		}
	}

	// Redaction checks.
	dec, err := box.DecryptWithStatus(s1)
	if err != nil {
		t.Fatalf("DecryptWithStatus: %v", err)
	}
	if dec.NeedsReencryption {
		t.Fatalf("expected NeedsReencryption == false")
	}
	if strings.Contains(fmt.Sprint(dec), "sk-live-secret-9999") {
		t.Fatalf("DecryptedSecret leaked plaintext in fmt.Sprint")
	}
	if b, _ := json.Marshal(dec); strings.Contains(string(b), "sk-live-secret-9999") {
		t.Fatalf("DecryptedSecret leaked plaintext in JSON: %s", b)
	}
	if strings.Contains(fmt.Sprint(box), testHexKeyPrimary) {
		t.Fatalf("SecretBox leaked key in fmt.Sprint")
	}
	cfg := usersecrets.Config{
		EncryptionKey:    testHexKeyPrimary,
		PreviousKeys:     []string{testHexKeyOld},
		BetterAuthSecret: "super-secret-better-auth",
	}
	cfgStr := fmt.Sprint(cfg)
	if strings.Contains(cfgStr, testHexKeyPrimary) || strings.Contains(cfgStr, "super-secret-better-auth") || !strings.Contains(cfgStr, "[REDACTED]") {
		t.Fatalf("Config.String failed redaction: %s", cfgStr)
	}

	// Last4 and AIProviderKind helpers.
	if got := usersecrets.Last4("sk-12345678"); got != "5678" {
		t.Fatalf("Last4 = %q, want 5678", got)
	}
	if got := usersecrets.Last4("ab"); got != "ab" {
		t.Fatalf("Last4 short = %q, want ab", got)
	}
	if got := usersecrets.Last4("🔑αβγδ"); got != "αβγδ" {
		t.Fatalf("Last4 unicode = %q, want αβγδ", got)
	}
	if got := usersecrets.AIProviderKind(" openai "); got != "ai-provider:openai" {
		t.Fatalf("AIProviderKind = %q", got)
	}
}

func TestVaultOperationsRotationAndConcurrency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Seed a MemoryStore with a genuine Rust/ZTS ciphertext sealed under BETTER_AUTH_SECRET.
	store := usersecrets.NewMemoryStore()
	const rustSealed = "v1.AAECAwQFBgcICQoL._-r71AtyhHhPsQaLI-ea2g.z0RjE_3kDG6t7zb2pgF5VnG7NYTOL5W2d5FVJ0Phid1N3A"
	if err := store.UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID:     "migrated_user",
		Kind:       usersecrets.AIProviderKind("openai"),
		Ciphertext: rustSealed,
		Last4:      "1234",
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed migrated_user: %v", err)
	}
	if err := store.UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID:     "batch_user",
		Kind:       usersecrets.AIProviderKind("openai"),
		Ciphertext: rustSealed,
		Last4:      "1234",
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed batch_user: %v", err)
	}

	box, err := usersecrets.NewSecretBoxFromConfig(usersecrets.Config{
		EncryptionKey:    testHexKeyPrimary,
		BetterAuthSecret: "better-auth-test-secret-do-not-use-in-prod",
	}, "", nil)
	if err != nil {
		t.Fatalf("NewSecretBoxFromConfig: %v", err)
	}
	vault := usersecrets.NewVault(box, store).WithAutoRotateOnRead(true)

	// Reading migrated_user decrypts the Rust/ZTS vector AND auto-rotates to primary key!
	plain, ok, err := vault.Get(ctx, "migrated_user", usersecrets.AIProviderKind("openai"))
	if err != nil || !ok || plain != "sk-proj-zts-cross-compat-test-1234" {
		t.Fatalf("Get migrated_user = (%q, %t, %v)", plain, ok, err)
	}
	rec, ok, _ := store.GetRecord(ctx, "migrated_user", usersecrets.AIProviderKind("openai"))
	if !ok || rec.Ciphertext == rustSealed {
		t.Fatalf("expected auto-rotate on read to replace old ciphertext")
	}
	primaryKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	primaryOnly := usersecrets.NewSecretBox(primaryKey)
	if dec, err := primaryOnly.Decrypt(rec.Ciphertext); err != nil || dec != "sk-proj-zts-cross-compat-test-1234" {
		t.Fatalf("primaryOnly decrypt after auto-rotate = (%q, %v)", dec, err)
	}

	// RotateAll rotates remaining batch_user and skips already-current migrated_user.
	report, err := vault.RotateAll(ctx)
	if err != nil {
		t.Fatalf("RotateAll: %v", err)
	}
	if report.Scanned != 2 || report.Rotated != 1 || report.AlreadyCurrent != 1 {
		t.Fatalf("RotateAll report = %+v, want {2, 1, 1}", report)
	}

	// Second pass is a no-op.
	report2, err := vault.RotateAll(ctx)
	if err != nil || report2.Rotated != 0 || report2.AlreadyCurrent != 2 {
		t.Fatalf("second RotateAll = (%+v, %v)", report2, err)
	}

	// Upsert, list summaries with prefix filtering, JSON safety, and tenant isolation.
	sum, err := vault.Upsert(ctx, "user_1", usersecrets.AIProviderKind("openai"), "sk-openai-test-4321")
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if sum.Kind != "ai-provider:openai" || sum.Last4 != "4321" {
		t.Fatalf("summary = %+v", sum)
	}
	sumJSON, _ := json.Marshal(sum)
	if strings.Contains(string(sumJSON), "sk-openai") || strings.Contains(string(sumJSON), "ciphertext") {
		t.Fatalf("summary JSON leaked sensitive data: %s", sumJSON)
	}

	_, _ = vault.Upsert(ctx, "user_1", usersecrets.AIProviderKind("anthropic"), "sk-ant-9876")
	_, _ = vault.Upsert(ctx, "user_1", "webhook:stripe", "whsec_abcdef")
	_, _ = vault.Upsert(ctx, "user_2", usersecrets.AIProviderKind("openai"), "sk-other-0000")

	aiSums, err := vault.ListSummaries(ctx, "user_1", usersecrets.AIProviderKindPrefix)
	if err != nil || len(aiSums) != 2 || aiSums[0].Kind != "ai-provider:anthropic" || aiSums[1].Kind != "ai-provider:openai" {
		t.Fatalf("ListSummaries prefix = (%+v, %v)", aiSums, err)
	}
	if allSums, err := vault.ListSummaries(ctx, "user_1", ""); err != nil || len(allSums) != 3 {
		t.Fatalf("ListSummaries all = (%+v, %v)", allSums, err)
	}
	if _, ok, _ := vault.Get(ctx, "user_2", "webhook:stripe"); ok {
		t.Fatalf("tenant isolation breach: user_2 read user_1 secret")
	}

	// Delete isolation.
	if deleted, err := vault.Delete(ctx, "user_2", "webhook:stripe"); err != nil || deleted {
		t.Fatalf("cross-tenant delete = (%t, %v)", deleted, err)
	}
	if deleted, err := vault.Delete(ctx, "user_1", "webhook:stripe"); err != nil || !deleted {
		t.Fatalf("owner delete = (%t, %v)", deleted, err)
	}

	// Concurrent reads/writes under -race.
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			uid := fmt.Sprintf("race_user_%d", n%4)
			kind := fmt.Sprintf("ai-provider:p%d", n%3)
			secretVal := fmt.Sprintf("sk-concurrent-%04d", n)
			if _, err := vault.Upsert(ctx, uid, kind, secretVal); err != nil {
				t.Errorf("concurrent Upsert: %v", err)
				return
			}
			if _, _, err := vault.Get(ctx, uid, kind); err != nil {
				t.Errorf("concurrent Get: %v", err)
			}
			if _, err := vault.ListSummaries(ctx, uid, usersecrets.AIProviderKindPrefix); err != nil {
				t.Errorf("concurrent ListSummaries: %v", err)
			}
		}(i)
	}
	wg.Wait()
}

func TestLaravelPackageRegistrationAndHTTPRoutes(t *testing.T) {
	t.Parallel()

	env := config.NewEnv(map[string]string{
		"APP_ENV":                "testing",
		"APP_KEY":                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SECRETS_ENCRYPTION_KEY": testHexKeyPrimary,
		"SECRETS_PREVIOUS_KEYS":  testHexKeyOld,
	})
	app, err := laravel.New(laravel.Options{
		Config: config.FromEnv(env),
		Env:    env,
		Packages: []laravel.Package{
			usersecrets.New(),
		},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/secrets", func(r *web.Request) *web.Response {
					vault := usersecrets.From(r)
					summary, err := vault.Upsert(r, "u_42", usersecrets.AIProviderKind("openai"), "sk-laravel-test-8888")
					if err != nil {
						return web.Fail(err)
					}
					return web.Created(summary)
				})
				route.Get("/secrets", func(r *web.Request) *web.Response {
					vault := usersecrets.From(r)
					list, err := vault.ListSummaries(r, "u_42", usersecrets.AIProviderKindPrefix)
					if err != nil {
						return web.Fail(err)
					}
					return web.JSON(list)
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	postRec := httptest.NewRecorder()
	app.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/api/secrets", nil))
	if postRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/secrets status = %d, want 201; body=%s", postRec.Code, postRec.Body.String())
	}
	var sum usersecrets.SecretSummary
	if err := json.Unmarshal(postRec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if sum.Kind != "ai-provider:openai" || sum.Last4 != "8888" {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if strings.Contains(postRec.Body.String(), "sk-laravel-test") {
		t.Fatalf("HTTP response leaked plaintext: %s", postRec.Body.String())
	}

	getRec := httptest.NewRecorder()
	app.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/secrets", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/secrets status = %d, want 200; body=%s", getRec.Code, getRec.Body.String())
	}
	if !strings.Contains(getRec.Body.String(), `"last4":"8888"`) {
		t.Fatalf("expected summary in GET response, got: %s", getRec.Body.String())
	}

	// Verify APP_KEY HKDF fallback works when SECRETS_ENCRYPTION_KEY is unset.
	fallbackEnv := config.NewEnv(map[string]string{
		"APP_ENV": "testing",
		"APP_KEY": "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	fallbackApp, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(fallbackEnv),
		Env:      fallbackEnv,
		Packages: []laravel.Package{usersecrets.New()},
	})
	if err != nil {
		t.Fatalf("APP_KEY fallback laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = fallbackApp.Close() })
	fbVault := usersecrets.From(fallbackApp.Context(context.Background()))
	if _, err := fbVault.Upsert(context.Background(), "u_fallback", "ai-provider:gemini", "AIza-7777"); err != nil {
		t.Fatalf("fallback Upsert: %v", err)
	}
	expectedKey, _ := usersecrets.DeriveHKDFKey("base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	rec, ok, _ := fbVault.Store().GetRecord(context.Background(), "u_fallback", "ai-provider:gemini")
	if !ok {
		t.Fatalf("expected stored record")
	}
	if got, err := usersecrets.NewSecretBox(expectedKey).Decrypt(rec.Ciphertext); err != nil || got != "AIza-7777" {
		t.Fatalf("APP_KEY HKDF direct decrypt = (%q, %v), want AIza-7777", got, err)
	}

	// Verify startup fails cleanly if no encryption key is configured at all.
	emptyEnv := config.NewEnv(map[string]string{"APP_ENV": "testing"})
	emptyCfg := config.FromEnv(emptyEnv)
	emptyCfg.App.Key = ""
	emptyCfg.App.PreviousKeys = nil
	_, err = laravel.New(laravel.Options{
		Config:   emptyCfg,
		Env:      emptyEnv,
		Packages: []laravel.Package{usersecrets.New()},
	})
	if err == nil || !errors.Is(err, usersecrets.ErrConfig) {
		t.Fatalf("expected ErrConfig when no key set, got: %v", err)
	}
}

type interceptingCASStore struct {
	*usersecrets.MemoryStore
	onBeforeUpdate func()
}

func (s *interceptingCASStore) UpdateCiphertextIf(ctx context.Context, userID, kind, expectedOld, fresh string, updatedAt time.Time) (bool, error) {
	if s.onBeforeUpdate != nil {
		s.onBeforeUpdate()
	}
	return s.MemoryStore.UpdateCiphertextIf(ctx, userID, kind, expectedOld, fresh, updatedAt)
}

func TestSecurityAuditRegressions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	primaryKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	oldKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyOld)
	oldBox := usersecrets.NewSecretBox(oldKey)
	rotatedBox := usersecrets.NewSecretBoxWithPreviousKeys(primaryKey, [][usersecrets.KeyBytes]byte{oldKey})

	// 1. Invalid UTF-8 rejected upfront before encryption/persistence.
	badUTF8 := string([]byte{0xff, 0xfe, 'a'})
	if _, err := rotatedBox.Encrypt(badUTF8); !errors.Is(err, usersecrets.ErrFormat) {
		t.Fatalf("Encrypt(invalid UTF-8) err = %v, want ErrFormat", err)
	}
	var iv [usersecrets.IVBytes]byte
	if _, err := usersecrets.SealWithIV(primaryKey, iv, badUTF8); !errors.Is(err, usersecrets.ErrFormat) {
		t.Fatalf("SealWithIV(invalid UTF-8) err = %v, want ErrFormat", err)
	}
	vCheck := usersecrets.NewVault(rotatedBox, nil)
	if _, err := vCheck.Upsert(ctx, "u1", "k1", badUTF8); !errors.Is(err, usersecrets.ErrInvalidInput) {
		t.Fatalf("Upsert(invalid UTF-8) err = %v, want ErrInvalidInput", err)
	}

	// 2. CAS prevents stale Get auto-rotate from overwriting a concurrent Upsert.
	mem := usersecrets.NewMemoryStore()
	oldSealed, err := oldBox.Encrypt("sk-old-value-1111")
	if err != nil {
		t.Fatalf("oldBox.Encrypt: %v", err)
	}
	_ = mem.UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID:     "u_race",
		Kind:       "ai-provider:openai",
		Ciphertext: oldSealed,
		Last4:      "1111",
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
	})
	var vault *usersecrets.Vault
	interleaved := false
	hooked := &interceptingCASStore{
		MemoryStore: mem,
		onBeforeUpdate: func() {
			if !interleaved {
				interleaved = true
				// Simulate concurrent Upsert writing a newer secret before Get's rotation write lands.
				_, _ = vault.Upsert(ctx, "u_race", "ai-provider:openai", "sk-new-value-9999")
			}
		},
	}
	vault = usersecrets.NewVault(rotatedBox, hooked).WithAutoRotateOnRead(true)
	if got, ok, err := vault.Get(ctx, "u_race", "ai-provider:openai"); err != nil || !ok || got != "sk-old-value-1111" {
		t.Fatalf("first Get = (%q, %v, %v)", got, ok, err)
	}
	// Subsequent Get MUST see the newer Upsert value, NOT the stale rotated old value!
	if got, ok, err := vault.Get(ctx, "u_race", "ai-provider:openai"); err != nil || !ok || got != "sk-new-value-9999" {
		t.Fatalf("concurrent Upsert was clobbered by stale rotation: got (%q, %v, %v)", got, ok, err)
	}

	// 3. RotateAll skips undecryptable row, rotates subsequent healthy rows, reports Failed & ErrAuthentication.
	rotStore := usersecrets.NewMemoryStore()
	var unknownKey [usersecrets.KeyBytes]byte
	for i := range unknownKey {
		unknownKey[i] = 0x55
	}
	corruptSealed, _ := usersecrets.NewSecretBox(unknownKey).Encrypt("sk-unknown-key")
	healthyOldSealed, _ := oldBox.Encrypt("sk-healthy-old-2222")
	_ = rotStore.UpsertRecord(ctx, usersecrets.SecretRecord{UserID: "a_corrupt", Kind: "k", Ciphertext: corruptSealed, Last4: "key"})
	_ = rotStore.UpsertRecord(ctx, usersecrets.SecretRecord{UserID: "z_healthy", Kind: "k", Ciphertext: healthyOldSealed, Last4: "2222"})
	rotVault := usersecrets.NewVault(rotatedBox, rotStore)
	rep, err := rotVault.RotateAll(ctx)
	if !errors.Is(err, usersecrets.ErrAuthentication) {
		t.Fatalf("RotateAll err = %v, want ErrAuthentication", err)
	}
	if rep.Scanned != 2 || rep.Failed != 1 || rep.Rotated != 1 {
		t.Fatalf("RotateAll report = %+v, want Scanned=2 Failed=1 Rotated=1", rep)
	}
	recHealthy, ok, _ := rotStore.GetRecord(ctx, "z_healthy", "k")
	if !ok {
		t.Fatal("missing z_healthy record")
	}
	if dec, decErr := usersecrets.NewSecretBox(primaryKey).Decrypt(recHealthy.Ciphertext); decErr != nil || dec != "sk-healthy-old-2222" {
		t.Fatalf("z_healthy was not rotated under primary key: (%q, %v)", dec, decErr)
	}

	// 4. Re-registering Vault preserves default MemoryStore records.
	env := config.NewEnv(map[string]string{
		"APP_ENV":                "testing",
		"APP_KEY":                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SECRETS_ENCRYPTION_KEY": testHexKeyPrimary,
	})
	vPkg := usersecrets.New()
	app1, err := laravel.New(laravel.Options{Config: config.FromEnv(env), Env: env, Packages: []laravel.Package{vPkg}})
	if err != nil {
		t.Fatalf("app1: %v", err)
	}
	t.Cleanup(func() { _ = app1.Close() })
	if _, err := vPkg.Upsert(ctx, "u_keep", "k_keep", "sk-persist-1234"); err != nil {
		t.Fatalf("Upsert before re-register: %v", err)
	}
	app2, err := laravel.New(laravel.Options{Config: config.FromEnv(env), Env: env, Packages: []laravel.Package{vPkg}})
	if err != nil {
		t.Fatalf("app2: %v", err)
	}
	t.Cleanup(func() { _ = app2.Close() })
	if got, ok, err := vPkg.Get(ctx, "u_keep", "k_keep"); err != nil || !ok || got != "sk-persist-1234" {
		t.Fatalf("re-Register wiped default store: got (%q, %v, %v)", got, ok, err)
	}
}

// baseOnlyStore implements ONLY usersecrets.Store (not ConditionalCiphertextUpdater).
type baseOnlyStore struct {
	mu                   sync.Mutex
	inner                *usersecrets.MemoryStore
	updateCiphertextHits int
}

func (s *baseOnlyStore) UpsertRecord(ctx context.Context, record usersecrets.SecretRecord) error {
	return s.inner.UpsertRecord(ctx, record)
}
func (s *baseOnlyStore) GetRecord(ctx context.Context, userID, kind string) (usersecrets.SecretRecord, bool, error) {
	return s.inner.GetRecord(ctx, userID, kind)
}
func (s *baseOnlyStore) DeleteRecord(ctx context.Context, userID, kind string) (bool, error) {
	return s.inner.DeleteRecord(ctx, userID, kind)
}
func (s *baseOnlyStore) ListSummaries(ctx context.Context, userID, kindPrefix string) ([]usersecrets.SecretSummary, error) {
	return s.inner.ListSummaries(ctx, userID, kindPrefix)
}
func (s *baseOnlyStore) ListRecordsForUser(ctx context.Context, userID string) ([]usersecrets.SecretRecord, error) {
	return s.inner.ListRecordsForUser(ctx, userID)
}
func (s *baseOnlyStore) ListAllRecords(ctx context.Context) ([]usersecrets.SecretRecord, error) {
	return s.inner.ListAllRecords(ctx)
}
func (s *baseOnlyStore) UpdateCiphertext(ctx context.Context, userID, kind, ciphertext string, updatedAt time.Time) error {
	s.mu.Lock()
	s.updateCiphertextHits++
	s.mu.Unlock()
	return s.inner.UpdateCiphertext(ctx, userID, kind, ciphertext, updatedAt)
}

type failingCASStore struct {
	*usersecrets.MemoryStore
	casErr error
}

func (s *failingCASStore) UpdateCiphertextIf(_ context.Context, _, _, _, _ string, _ time.Time) (bool, error) {
	return false, s.casErr
}

type streamingStore struct {
	*usersecrets.MemoryStore
	records        []usersecrets.SecretRecord
	listAllCalled  bool
	processedWhile bool
	yielded        int
	updated        int
}

func (s *streamingStore) ListAllRecords(ctx context.Context) ([]usersecrets.SecretRecord, error) {
	s.listAllCalled = true
	return s.MemoryStore.ListAllRecords(ctx)
}

func (s *streamingStore) UpdateCiphertextIf(ctx context.Context, userID, kind, expectedOld, fresh string, updatedAt time.Time) (bool, error) {
	if s.yielded < len(s.records) {
		s.processedWhile = true
	}
	s.updated++
	return s.MemoryStore.UpdateCiphertextIf(ctx, userID, kind, expectedOld, fresh, updatedAt)
}

func (s *streamingStore) IterateRecords(ctx context.Context, visit func(usersecrets.SecretRecord) error) error {
	for _, rec := range s.records {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.yielded++
		if err := visit(rec); err != nil {
			return err
		}
	}
	return nil
}

type unsortedSummariesStore struct {
	*usersecrets.MemoryStore
	raw []usersecrets.SecretSummary
}

func (s *unsortedSummariesStore) ListSummaries(_ context.Context, _, _ string) ([]usersecrets.SecretSummary, error) {
	return s.raw, nil
}

func TestAstraRegressionNonCASRotationRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	primaryKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	oldKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyOld)
	oldBox := usersecrets.NewSecretBox(oldKey)
	rotatedBox := usersecrets.NewSecretBoxWithPreviousKeys(primaryKey, [][usersecrets.KeyBytes]byte{oldKey})

	base := &baseOnlyStore{inner: usersecrets.NewMemoryStore()}
	oldSealed, err := oldBox.Encrypt("sk-old-1111")
	if err != nil {
		t.Fatalf("oldBox.Encrypt: %v", err)
	}
	_ = base.UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID: "u1", Kind: "k1", Ciphertext: oldSealed, Last4: "1111",
	})

	var hookCalls int
	var hookErr error
	vault := usersecrets.NewVault(rotatedBox, base).
		WithAutoRotateOnRead(true).
		WithAutoRotateErrorHandler(func(_ context.Context, _, _ string, err error) {
			hookCalls++
			hookErr = err
		})

	// Lazy rotation must NOT fall back to unconditional UpdateCiphertext.
	plain, ok, err := vault.Get(ctx, "u1", "k1")
	if err != nil || !ok || plain != "sk-old-1111" {
		t.Fatalf("Get = (%q, %v, %v)", plain, ok, err)
	}
	if base.updateCiphertextHits != 0 {
		t.Fatalf("expected 0 unconditional UpdateCiphertext calls, got %d", base.updateCiphertextHits)
	}
	if hookCalls != 1 || !errors.Is(hookErr, usersecrets.ErrConfig) {
		t.Fatalf("hook = (%d, %v), want (1, ErrConfig)", hookCalls, hookErr)
	}

	// Batch rotation must also refuse non-CAS stores without unconditional writes.
	if _, err := vault.RotateAll(ctx); !errors.Is(err, usersecrets.ErrConfig) {
		t.Fatalf("RotateAll err = %v, want ErrConfig", err)
	}
	if _, err := vault.RotateForUser(ctx, "u1"); !errors.Is(err, usersecrets.ErrConfig) {
		t.Fatalf("RotateForUser err = %v, want ErrConfig", err)
	}
	if base.updateCiphertextHits != 0 {
		t.Fatalf("expected 0 unconditional UpdateCiphertext calls after batch rotate, got %d", base.updateCiphertextHits)
	}
}

func TestAstraRegressionAutoRotateErrorHook(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	primaryKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	oldKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyOld)
	oldBox := usersecrets.NewSecretBox(oldKey)
	rotatedBox := usersecrets.NewSecretBoxWithPreviousKeys(primaryKey, [][usersecrets.KeyBytes]byte{oldKey})

	sentinel := errors.New("db write failed")
	mem := usersecrets.NewMemoryStore()
	oldSealed, _ := oldBox.Encrypt("sk-persist-err-4444")
	_ = mem.UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID: "u1", Kind: "ai-provider:openai", Ciphertext: oldSealed, Last4: "4444",
	})

	store := &failingCASStore{MemoryStore: mem, casErr: sentinel}
	var gotCount int
	var gotUID, gotKind string
	var gotErr error
	vault := usersecrets.NewVault(rotatedBox, store).
		WithAutoRotateOnRead(true).
		WithAutoRotateErrorHandler(func(_ context.Context, uid, kind string, err error) {
			gotCount++
			gotUID, gotKind, gotErr = uid, kind, err
		})

	plain, ok, err := vault.Get(ctx, "u1", "ai-provider:openai")
	if err != nil || !ok || plain != "sk-persist-err-4444" {
		t.Fatalf("Get = (%q, %v, %v)", plain, ok, err)
	}
	if gotCount != 1 || gotUID != "u1" || gotKind != "ai-provider:openai" || !errors.Is(gotErr, sentinel) {
		t.Fatalf("hook got (%d, %q, %q, %v), want (1, u1, ai-provider:openai, sentinel)", gotCount, gotUID, gotKind, gotErr)
	}
	rec, ok, _ := mem.GetRecord(ctx, "u1", "ai-provider:openai")
	if !ok || rec.Ciphertext != oldSealed {
		t.Fatalf("original record should remain unchanged")
	}

	// CAS conflict (false, nil) must NOT invoke the error handler.
	var conflictHookCalls int
	var v2 *usersecrets.Vault
	interleaved := false
	conflictStore := &interceptingCASStore{
		MemoryStore: mem,
		onBeforeUpdate: func() {
			if !interleaved {
				interleaved = true
				_, _ = v2.Upsert(ctx, "u1", "ai-provider:openai", "sk-concurrent-5555")
			}
		},
	}
	v2 = usersecrets.NewVault(rotatedBox, conflictStore).
		WithAutoRotateOnRead(true).
		WithAutoRotateErrorHandler(func(_ context.Context, _, _ string, _ error) {
			conflictHookCalls++
		})
	if _, ok, err := v2.Get(ctx, "u1", "ai-provider:openai"); err != nil || !ok {
		t.Fatalf("conflict Get failed: %v", err)
	}
	if conflictHookCalls != 0 {
		t.Fatalf("CAS conflict should not trigger error hook, got %d calls", conflictHookCalls)
	}
}

func TestAstraRegressionRotationConflictsCancellationAndStreaming(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	primaryKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	oldKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyOld)
	oldBox := usersecrets.NewSecretBox(oldKey)
	rotatedBox := usersecrets.NewSecretBoxWithPreviousKeys(primaryKey, [][usersecrets.KeyBytes]byte{oldKey})

	// 1. Conflicted counter on concurrent update & concurrent delete.
	mem := usersecrets.NewMemoryStore()
	sUpdate, _ := oldBox.Encrypt("sk-old-update")
	sDelete, _ := oldBox.Encrypt("sk-old-delete")
	_ = mem.UpsertRecord(ctx, usersecrets.SecretRecord{UserID: "u1", Kind: "a_update", Ciphertext: sUpdate, Last4: "date"})
	_ = mem.UpsertRecord(ctx, usersecrets.SecretRecord{UserID: "u1", Kind: "b_delete", Ciphertext: sDelete, Last4: "lete"})

	var v *usersecrets.Vault
	step := 0
	hooked := &interceptingCASStore{
		MemoryStore: mem,
		onBeforeUpdate: func() {
			step++
			if step == 1 {
				_, _ = v.Upsert(ctx, "u1", "a_update", "sk-newer-update")
			} else if step == 2 {
				_, _ = v.Delete(ctx, "u1", "b_delete")
			}
		},
	}
	v = usersecrets.NewVault(rotatedBox, hooked)
	rep, err := v.RotateAll(ctx)
	if err != nil {
		t.Fatalf("RotateAll with conflicts returned err: %v", err)
	}
	if rep.Scanned != 2 || rep.Conflicted != 2 || rep.Rotated != 0 || rep.AlreadyCurrent != 0 || rep.Failed != 0 {
		t.Fatalf("report = %+v, want Scanned=2 Conflicted=2", rep)
	}
	if rep.Scanned != rep.Rotated+rep.AlreadyCurrent+rep.Failed+rep.Conflicted {
		t.Fatalf("invariant broken: %+v", rep)
	}
	if got, ok, err := v.Get(ctx, "u1", "a_update"); err != nil || !ok || got != "sk-newer-update" {
		t.Fatalf("concurrent update lost: (%q, %v, %v)", got, ok, err)
	}
	if _, ok, err := v.Get(ctx, "u1", "b_delete"); err != nil || ok {
		t.Fatalf("concurrent delete resurrected: (%v, %v)", ok, err)
	}

	// 2. Context cancellation before and mid-batch.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	repCancel, err := v.RotateAll(canceledCtx)
	if !errors.Is(err, context.Canceled) || repCancel.Scanned != 0 {
		t.Fatalf("pre-canceled RotateAll = (%+v, %v), want Scanned=0 + context.Canceled", repCancel, err)
	}

	memCancel := usersecrets.NewMemoryStore()
	for i := range 3 {
		c, _ := oldBox.Encrypt(fmt.Sprintf("sk-cancel-%d", i))
		_ = memCancel.UpsertRecord(ctx, usersecrets.SecretRecord{
			UserID: "u1", Kind: fmt.Sprintf("k_%d", i), Ciphertext: c, Last4: "0000",
		})
	}
	midCtx, midCancel := context.WithCancel(ctx)
	var midCalls int
	midStore := &interceptingCASStore{
		MemoryStore: memCancel,
		onBeforeUpdate: func() {
			midCalls++
			if midCalls == 1 {
				// Let first CAS succeed, then cancel before second record.
			}
		},
	}
	// Cancel right after first update completes by using streamingStore wrapper.
	midStream := &streamingStore{MemoryStore: midStore.MemoryStore}
	allRecs, _ := memCancel.ListAllRecords(ctx)
	midStream.records = allRecs
	var wrappedMid = &postUpdateCancelStore{
		streamingStore: midStream,
		cancel:         midCancel,
	}
	vMid := usersecrets.NewVault(rotatedBox, wrappedMid)
	repMid, err := vMid.RotateAll(midCtx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-cancel RotateAll err = %v, want context.Canceled", err)
	}
	if repMid.Scanned != 1 || repMid.Rotated != 1 {
		t.Fatalf("mid-cancel report = %+v, want Scanned=1 Rotated=1", repMid)
	}

	// 3. Streaming RecordIterator begins processing before enumeration finishes and does not call ListAllRecords.
	streamMem := usersecrets.NewMemoryStore()
	streamRecs := make([]usersecrets.SecretRecord, 0, 10)
	for i := range 10 {
		c, _ := oldBox.Encrypt(fmt.Sprintf("sk-stream-%02d", i))
		rec := usersecrets.SecretRecord{
			UserID: "u_stream", Kind: fmt.Sprintf("k_%02d", i), Ciphertext: c, Last4: "0000",
		}
		_ = streamMem.UpsertRecord(ctx, rec)
		streamRecs = append(streamRecs, rec)
	}
	ss := &streamingStore{MemoryStore: streamMem, records: streamRecs}
	vStream := usersecrets.NewVault(rotatedBox, ss)
	repStream, err := vStream.RotateAll(ctx)
	if err != nil {
		t.Fatalf("streaming RotateAll: %v", err)
	}
	if ss.listAllCalled {
		t.Fatalf("RotateAll called ListAllRecords instead of RecordIterator.IterateRecords")
	}
	if !ss.processedWhile {
		t.Fatalf("expected streaming rotation to process records incrementally before full enumeration")
	}
	if repStream.Scanned != 10 || repStream.Rotated != 10 {
		t.Fatalf("streaming report = %+v, want 10/10", repStream)
	}
}

type postUpdateCancelStore struct {
	*streamingStore
	cancel context.CancelFunc
}

func (s *postUpdateCancelStore) UpdateCiphertextIf(ctx context.Context, userID, kind, expectedOld, fresh string, updatedAt time.Time) (bool, error) {
	ok, err := s.streamingStore.UpdateCiphertextIf(ctx, userID, kind, expectedOld, fresh, updatedAt)
	if ok && err == nil {
		s.cancel()
	}
	return ok, err
}

func TestAstraRegressionLaravelAutoRotateOverrideAndStoredRecordHTTP500(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	primaryKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	oldKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyOld)
	oldBox := usersecrets.NewSecretBox(oldKey)
	oldSealed, _ := oldBox.Encrypt("sk-auto-override-1234")

	// 1. Explicit WithAutoRotateOnRead(true) survives Register even when env var is unset.
	envUnset := config.NewEnv(map[string]string{
		"APP_ENV":                "testing",
		"SECRETS_ENCRYPTION_KEY": testHexKeyPrimary,
		"SECRETS_PREVIOUS_KEYS":  testHexKeyOld,
	})
	vTrue := usersecrets.New().WithAutoRotateOnRead(true)
	appTrue, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(envUnset),
		Env:      envUnset,
		Packages: []laravel.Package{vTrue},
	})
	if err != nil {
		t.Fatalf("appTrue: %v", err)
	}
	t.Cleanup(func() { _ = appTrue.Close() })
	_ = vTrue.Store().UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID: "u1", Kind: "k1", Ciphertext: oldSealed, Last4: "1234",
	})
	if _, ok, err := vTrue.Get(ctx, "u1", "k1"); err != nil || !ok {
		t.Fatalf("vTrue.Get: %v", err)
	}
	rec, _, _ := vTrue.Store().GetRecord(ctx, "u1", "k1")
	if rec.Ciphertext == oldSealed {
		t.Fatalf("WithAutoRotateOnRead(true) was overridden by Register")
	}

	// 2. Explicit WithAutoRotateOnRead(false) survives Register even when env var is true.
	envTrue := config.NewEnv(map[string]string{
		"APP_ENV":                     "testing",
		"SECRETS_ENCRYPTION_KEY":      testHexKeyPrimary,
		"SECRETS_PREVIOUS_KEYS":       testHexKeyOld,
		"SECRETS_AUTO_ROTATE_ON_READ": "true",
	})
	vFalse := usersecrets.New().WithAutoRotateOnRead(false)
	appFalse, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(envTrue),
		Env:      envTrue,
		Packages: []laravel.Package{vFalse},
	})
	if err != nil {
		t.Fatalf("appFalse: %v", err)
	}
	t.Cleanup(func() { _ = appFalse.Close() })
	_ = vFalse.Store().UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID: "u1", Kind: "k1", Ciphertext: oldSealed, Last4: "1234",
	})
	if _, ok, err := vFalse.Get(ctx, "u1", "k1"); err != nil || !ok {
		t.Fatalf("vFalse.Get: %v", err)
	}
	recF, _, _ := vFalse.Store().GetRecord(ctx, "u1", "k1")
	if recF.Ciphertext != oldSealed {
		t.Fatalf("WithAutoRotateOnRead(false) was overridden by env during Register")
	}

	// 3. Stored-record decrypt failure renders HTTP 500 via Laravel, while invalid input renders HTTP 422.
	var wrongKey [usersecrets.KeyBytes]byte
	for i := range wrongKey {
		wrongKey[i] = 0x77
	}
	unreadable, _ := usersecrets.NewSecretBox(wrongKey).Encrypt("sk-unreadable")

	vHTTP := usersecrets.New()
	appHTTP, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(envUnset),
		Env:      envUnset,
		Packages: []laravel.Package{vHTTP},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Get("/bad-input", func(r *web.Request) *web.Response {
					_, _, err := usersecrets.From(r).Get(r, "", "k1")
					if err != nil {
						return web.Fail(err)
					}
					return web.JSON(map[string]bool{"ok": true})
				})
				route.Get("/corrupt-record", func(r *web.Request) *web.Response {
					_, _, err := usersecrets.From(r).Get(r, "u_corrupt", "k_corrupt")
					if err != nil {
						return web.Fail(err)
					}
					return web.JSON(map[string]bool{"ok": true})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("appHTTP: %v", err)
	}
	t.Cleanup(func() { _ = appHTTP.Close() })
	_ = vHTTP.Store().UpsertRecord(ctx, usersecrets.SecretRecord{
		UserID: "u_corrupt", Kind: "k_corrupt", Ciphertext: unreadable, Last4: "able",
	})

	// Verify underlying sentinel error is preserved via Unwrap while StatusCode is 500.
	_, _, directErr := vHTTP.Get(ctx, "u_corrupt", "k_corrupt")
	if !errors.Is(directErr, usersecrets.ErrAuthentication) {
		t.Fatalf("directErr = %v, want ErrAuthentication via Unwrap", directErr)
	}
	var storedErr *usersecrets.StoredRecordError
	if !errors.As(directErr, &storedErr) || storedErr.StatusCode() != http.StatusInternalServerError {
		t.Fatalf("expected *StoredRecordError with 500, got %v", directErr)
	}

	req422 := httptest.NewRequest(http.MethodGet, "/api/bad-input", nil)
	req422.Header.Set("Accept", "application/json")
	rec422 := httptest.NewRecorder()
	appHTTP.ServeHTTP(rec422, req422)
	if rec422.Code != http.StatusUnprocessableEntity {
		t.Fatalf("GET /api/bad-input status = %d, want 422; body=%s", rec422.Code, rec422.Body.String())
	}

	req500 := httptest.NewRequest(http.MethodGet, "/api/corrupt-record", nil)
	req500.Header.Set("Accept", "application/json")
	rec500 := httptest.NewRecorder()
	appHTTP.ServeHTTP(rec500, req500)
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/corrupt-record status = %d, want 500; body=%s", rec500.Code, rec500.Body.String())
	}
	_ = primaryKey
}

func TestAstraRegressionZeroValueStoreUTF8AndSummaryOrdering(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Zero-value MemoryStore works safely under concurrent first writes.
	var zeroStore usersecrets.MemoryStore
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			err := zeroStore.UpsertRecord(ctx, usersecrets.SecretRecord{
				UserID: "u_zero", Kind: fmt.Sprintf("k_%d", n), Ciphertext: "v1.a.b.c", Last4: "0000",
			})
			if err != nil {
				t.Errorf("zeroStore UpsertRecord: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if _, ok, err := zeroStore.GetRecord(ctx, "u_zero", "k_0"); err != nil || !ok {
		t.Fatalf("zeroStore GetRecord = (%v, %v)", ok, err)
	}
	if deleted, err := zeroStore.DeleteRecord(ctx, "u_zero", "k_0"); err != nil || !deleted {
		t.Fatalf("zeroStore DeleteRecord = (%v, %v)", deleted, err)
	}

	// 2. UTF-8 validation on userID and kind.
	primaryKey, _ := usersecrets.DecodeConfiguredKey(testHexKeyPrimary)
	box := usersecrets.NewSecretBox(primaryKey)
	v := usersecrets.NewVault(box, nil)

	badUTF8 := string([]byte{0xff, 0xfe, 'a'})
	if _, err := v.Upsert(ctx, badUTF8, "k1", "sk-1234"); !errors.Is(err, usersecrets.ErrInvalidInput) {
		t.Fatalf("Upsert invalid UTF-8 userID err = %v, want ErrInvalidInput", err)
	}
	if _, err := v.Upsert(ctx, "u1", badUTF8, "sk-1234"); !errors.Is(err, usersecrets.ErrInvalidInput) {
		t.Fatalf("Upsert invalid UTF-8 kind err = %v, want ErrInvalidInput", err)
	}
	// Valid multibyte UTF-8 at exact 128-byte boundary succeeds and survives JSON round-trip.
	kind128 := strings.Repeat("é", 64) // 128 bytes
	sum, err := v.Upsert(ctx, "user_日本", kind128, "sk-utf8-9999")
	if err != nil {
		t.Fatalf("Upsert valid multibyte 128B: %v", err)
	}
	rawJSON, err := json.Marshal(sum)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decodedSum usersecrets.SecretSummary
	if err := json.Unmarshal(rawJSON, &decodedSum); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decodedSum.Kind != kind128 {
		t.Fatalf("JSON round-trip kind mismatch")
	}

	// 3. Vault.ListSummaries enforces ascending order even for unsorted custom Store without mutating store slice.
	backing := []usersecrets.SecretSummary{
		{Kind: "z_kind", Last4: "1111"},
		{Kind: "a_kind", Last4: "2222"},
		{Kind: "m_kind", Last4: "3333"},
	}
	customStore := &unsortedSummariesStore{
		MemoryStore: usersecrets.NewMemoryStore(),
		raw:         backing,
	}
	vCustom := usersecrets.NewVault(box, customStore)
	ordered, err := vCustom.ListSummaries(ctx, "u1", "")
	if err != nil {
		t.Fatalf("ListSummaries: %v", err)
	}
	if len(ordered) != 3 || ordered[0].Kind != "a_kind" || ordered[1].Kind != "m_kind" || ordered[2].Kind != "z_kind" {
		t.Fatalf("ListSummaries not sorted ascending: %+v", ordered)
	}
	if backing[0].Kind != "z_kind" {
		t.Fatalf("Vault.ListSummaries mutated store-owned slice")
	}
}
