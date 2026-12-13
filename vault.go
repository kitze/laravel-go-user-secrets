package usersecrets

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	laravel "go.laravel.com"
)

const (
	maxUserIDBytes            = 128
	maxKindBytes              = 128
	maxSecretBytes            = 16 * 1024
	maxRetainedRotationErrors = 64
)

// Config holds settings for the usersecrets Laravel package.
//
// Environment variables read during Register:
//   - SECRETS_ENCRYPTION_KEY: 64-char hex or base64 decoding to 32 bytes (also accepts "base64:")
//   - SECRETS_PREVIOUS_KEYS: comma-separated previous keys (hex, base64, "base64:", or "hkdf:<secret>")
//   - BETTER_AUTH_SECRET: optional ZTS / Better Auth secret (derived via HKDF-SHA256)
//   - SECRETS_AUTO_ROTATE_ON_READ: automatically re-encrypt rows opened via a previous key
type Config struct {
	EncryptionKey     string
	PreviousKeys      []string
	BetterAuthSecret  string
	AutoRotateOnRead  bool
	OnAutoRotateError func(ctx context.Context, userID, kind string, err error)
	Store             Store
}

// String redacts all encryption key material from logs and debug output.
func (c Config) String() string {
	enc := "<unset>"
	if strings.TrimSpace(c.EncryptionKey) != "" {
		enc = "[REDACTED]"
	}
	ba := "<unset>"
	if strings.TrimSpace(c.BetterAuthSecret) != "" {
		ba = "[REDACTED]"
	}
	return fmt.Sprintf(
		"Config{EncryptionKey:%s, PreviousKeysCount:%d, BetterAuthSecret:%s, AutoRotateOnRead:%t}",
		enc, len(c.PreviousKeys), ba, c.AutoRotateOnRead,
	)
}

// GoString redacts key material for %#v formatting.
func (c Config) GoString() string {
	return c.String()
}

// SecretRecord is the internal storage representation of an encrypted user secret.
// Ciphertext is excluded from JSON serialization so raw records never leak encrypted blobs.
type SecretRecord struct {
	UserID     string    `json:"userId"`
	Kind       string    `json:"kind"`
	Ciphertext string    `json:"-"`
	Last4      string    `json:"last4"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// SecretSummary is the safe public projection of a stored user secret.
// Contains ONLY kind, last4, and updatedAt — never plaintext or ciphertext.
type SecretSummary struct {
	Kind      string    `json:"kind"`
	Last4     string    `json:"last4"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// RotationReport summarizes a key-rotation pass over stored user secrets.
// Invariant: Scanned == Rotated + AlreadyCurrent + Failed + Conflicted.
type RotationReport struct {
	Scanned        int64 `json:"scanned"`
	Rotated        int64 `json:"rotated"`
	AlreadyCurrent int64 `json:"alreadyCurrent"`
	Conflicted     int64 `json:"conflicted,omitempty"`
	Failed         int64 `json:"failed,omitempty"`
}

// ConditionalCiphertextUpdater is a Store extension enabling atomic
// compare-and-swap ciphertext rotation so concurrent Upsert/Delete operations
// are never overwritten by stale rotation writes.
// Rotation operations require the store to implement this interface.
type ConditionalCiphertextUpdater interface {
	UpdateCiphertextIf(ctx context.Context, userID, kind, expectedCiphertext, newCiphertext string, updatedAt time.Time) (bool, error)
}

// RecordIterator is an optional Store extension enabling bounded-memory streaming
// iteration across all stored records during RotateAll.
type RecordIterator interface {
	IterateRecords(ctx context.Context, visit func(SecretRecord) error) error
}

// UserRecordIterator is an optional Store extension enabling bounded-memory streaming
// iteration across a single user's records during RotateForUser.
type UserRecordIterator interface {
	IterateRecordsForUser(ctx context.Context, userID string, visit func(SecretRecord) error) error
}

// Store defines the persistence backend for encrypted per-user secrets.
// Implementations must scope all operations strictly by (userID, kind).
type Store interface {
	UpsertRecord(ctx context.Context, record SecretRecord) error
	GetRecord(ctx context.Context, userID, kind string) (SecretRecord, bool, error)
	DeleteRecord(ctx context.Context, userID, kind string) (bool, error)
	ListSummaries(ctx context.Context, userID, kindPrefix string) ([]SecretSummary, error)
	ListRecordsForUser(ctx context.Context, userID string) ([]SecretRecord, error)
	ListAllRecords(ctx context.Context) ([]SecretRecord, error)
	UpdateCiphertext(ctx context.Context, userID, kind, ciphertext string, updatedAt time.Time) error
}

type secretKey struct {
	userID string
	kind   string
}

// MemoryStore is a race-free, in-memory implementation of Store suitable for tests,
// local development, and single-process apps.
type MemoryStore struct {
	mu      sync.RWMutex
	records map[secretKey]SecretRecord
}

// NewMemoryStore creates an empty race-free MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		records: make(map[secretKey]SecretRecord),
	}
}

func (m *MemoryStore) UpsertRecord(ctx context.Context, record SecretRecord) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.records == nil {
		m.records = make(map[secretKey]SecretRecord)
	}
	k := secretKey{userID: record.UserID, kind: record.Kind}
	if existing, ok := m.records[k]; ok {
		record.CreatedAt = existing.CreatedAt
	}
	m.records[k] = record
	return nil
}

func (m *MemoryStore) GetRecord(ctx context.Context, userID, kind string) (SecretRecord, bool, error) {
	if err := ctxErr(ctx); err != nil {
		return SecretRecord{}, false, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[secretKey{userID: userID, kind: kind}]
	return rec, ok, nil
}

func (m *MemoryStore) DeleteRecord(ctx context.Context, userID, kind string) (bool, error) {
	if err := ctxErr(ctx); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := secretKey{userID: userID, kind: kind}
	if _, ok := m.records[k]; !ok {
		return false, nil
	}
	delete(m.records, k)
	return true, nil
}

func (m *MemoryStore) ListSummaries(ctx context.Context, userID, kindPrefix string) ([]SecretSummary, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	m.mu.RLock()
	summaries := make([]SecretSummary, 0)
	for _, rec := range m.records {
		if rec.UserID != userID {
			continue
		}
		if kindPrefix != "" && !strings.HasPrefix(rec.Kind, kindPrefix) {
			continue
		}
		summaries = append(summaries, SecretSummary{
			Kind:      rec.Kind,
			Last4:     rec.Last4,
			UpdatedAt: rec.UpdatedAt,
		})
	}
	m.mu.RUnlock()
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].Kind < summaries[j].Kind
	})
	return summaries, nil
}

func (m *MemoryStore) ListRecordsForUser(ctx context.Context, userID string) ([]SecretRecord, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	m.mu.RLock()
	out := make([]SecretRecord, 0)
	for _, rec := range m.records {
		if rec.UserID == userID {
			out = append(out, rec)
		}
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}

func (m *MemoryStore) ListAllRecords(ctx context.Context) ([]SecretRecord, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	m.mu.RLock()
	out := make([]SecretRecord, 0, len(m.records))
	for _, rec := range m.records {
		out = append(out, rec)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}

// IterateRecords visits all stored records in deterministic (UserID, Kind) order
// without holding the store lock during visit callbacks.
func (m *MemoryStore) IterateRecords(ctx context.Context, visit func(SecretRecord) error) error {
	records, err := m.ListAllRecords(ctx)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		if err := visit(rec); err != nil {
			return err
		}
	}
	return nil
}

// IterateRecordsForUser visits all records for userID in deterministic Kind order
// without holding the store lock during visit callbacks.
func (m *MemoryStore) IterateRecordsForUser(ctx context.Context, userID string, visit func(SecretRecord) error) error {
	records, err := m.ListRecordsForUser(ctx, userID)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		if err := visit(rec); err != nil {
			return err
		}
	}
	return nil
}

func (m *MemoryStore) UpdateCiphertext(ctx context.Context, userID, kind, ciphertext string, updatedAt time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := secretKey{userID: userID, kind: kind}
	rec, ok := m.records[k]
	if !ok {
		return nil
	}
	rec.Ciphertext = ciphertext
	rec.UpdatedAt = updatedAt
	m.records[k] = rec
	return nil
}

// UpdateCiphertextIf atomically replaces ciphertext only if the stored record still
// holds expectedCiphertext, preventing lost updates from concurrent Upsert/Delete.
func (m *MemoryStore) UpdateCiphertextIf(ctx context.Context, userID, kind, expectedCiphertext, newCiphertext string, updatedAt time.Time) (bool, error) {
	if err := ctxErr(ctx); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := secretKey{userID: userID, kind: kind}
	rec, ok := m.records[k]
	if !ok || rec.Ciphertext != expectedCiphertext {
		return false, nil
	}
	rec.Ciphertext = newCiphertext
	rec.UpdatedAt = updatedAt
	m.records[k] = rec
	return true, nil
}

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// Vault is the encrypted per-user BYOK secret service and Laravel Package.
// Install it in laravel.Options.Packages using New(...) and retrieve it from request
// or job contexts via From(ctx).
type Vault struct {
	configure            []func(*Config)
	mu                   sync.RWMutex
	box                  *SecretBox
	store                Store
	autoRotateOnRead     bool
	autoRotateSet        bool
	onAutoRotateError    func(ctx context.Context, userID, kind string, err error)
	onAutoRotateErrorSet bool
	now                  func() time.Time
}

// Ensure Vault implements laravel.Package at compile time.
var _ laravel.Package = (*Vault)(nil)

// New creates a Vault Laravel package. Each configure callback runs after reading
// SECRETS_* / BETTER_AUTH_SECRET environment variables during Register.
func New(configure ...func(*Config)) *Vault {
	return &Vault{
		configure: configure,
		now:       func() time.Time { return time.Now().UTC() },
	}
}

// NewVault constructs a ready-to-use Vault directly without a Laravel application.
// If store is nil, a fresh MemoryStore is used.
func NewVault(box *SecretBox, store Store) *Vault {
	if store == nil {
		store = NewMemoryStore()
	}
	return &Vault{
		box:   box,
		store: store,
		now:   func() time.Time { return time.Now().UTC() },
	}
}

// WithAutoRotateOnRead enables or disables lazy re-encryption when Get opens a secret
// sealed under a previous key. Explicit calls take precedence over environment defaults
// during Laravel Register.
func (v *Vault) WithAutoRotateOnRead(enabled bool) *Vault {
	v.mu.Lock()
	v.autoRotateOnRead = enabled
	v.autoRotateSet = true
	v.mu.Unlock()
	return v
}

// WithAutoRotateErrorHandler installs an optional callback invoked when best-effort
// lazy rotation during Get fails to encrypt or persist a rotated ciphertext.
// Conditional-update conflicts (concurrent upsert/delete) are not treated as errors.
func (v *Vault) WithAutoRotateErrorHandler(fn func(ctx context.Context, userID, kind string, err error)) *Vault {
	v.mu.Lock()
	v.onAutoRotateError = fn
	v.onAutoRotateErrorSet = true
	v.mu.Unlock()
	return v
}

// Register installs the usersecrets package in a Laravel application.
// Safe to call multiple times: each call re-initializes settings identically.
func (v *Vault) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		EncryptionKey:    env.String("SECRETS_ENCRYPTION_KEY", ""),
		PreviousKeys:     env.List("SECRETS_PREVIOUS_KEYS"),
		BetterAuthSecret: env.String("BETTER_AUTH_SECRET", ""),
		AutoRotateOnRead: env.Bool("SECRETS_AUTO_ROTATE_ON_READ", false),
	}
	for _, change := range v.configure {
		if change != nil {
			change(&cfg)
		}
	}

	appCfg := app.Config()
	var appKey string
	var appPreviousKeys []string
	if appCfg != nil {
		appKey = appCfg.App.Key
		appPreviousKeys = appCfg.App.PreviousKeys
	}

	box, err := NewSecretBoxFromConfig(cfg, appKey, appPreviousKeys)
	if err != nil {
		return err
	}

	v.mu.Lock()
	v.box = box
	if cfg.Store != nil {
		v.store = cfg.Store
	} else if v.store == nil {
		v.store = NewMemoryStore()
	}
	if !v.autoRotateSet {
		v.autoRotateOnRead = cfg.AutoRotateOnRead
	}
	if !v.onAutoRotateErrorSet {
		v.onAutoRotateError = cfg.OnAutoRotateError
	}
	if v.now == nil {
		v.now = func() time.Time { return time.Now().UTC() }
	}
	v.mu.Unlock()

	app.Services(v)
	return nil
}

// From returns the Vault registered with ctx's Laravel application.
func From(ctx context.Context) *Vault {
	return laravel.ServicesOf[*Vault](ctx)
}

// String redacts cryptographic state for safe logging.
func (v *Vault) String() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return fmt.Sprintf("Vault{secretBox:%v, autoRotateOnRead:%t}", v.box, v.autoRotateOnRead)
}

// SecretBox returns the underlying SecretBox.
func (v *Vault) SecretBox() *SecretBox {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.box
}

// Store returns the underlying encrypted secret Store.
func (v *Vault) Store() Store {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.store
}

// Upsert encrypts and stores a secret for (userID, kind), returning ONLY the safe
// SecretSummary (kind, last4, updatedAt) — never plaintext or ciphertext.
func (v *Vault) Upsert(ctx context.Context, userID, kind, plaintext string) (SecretSummary, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return SecretSummary{}, err
	}
	k, err := validateKind(kind)
	if err != nil {
		return SecretSummary{}, err
	}
	if err := validateSecret(plaintext); err != nil {
		return SecretSummary{}, err
	}

	box, store, _, _, nowFn, err := v.snapshot()
	if err != nil {
		return SecretSummary{}, err
	}

	ciphertext, err := box.Encrypt(plaintext)
	if err != nil {
		return SecretSummary{}, err
	}
	now := nowFn()
	last4 := Last4(plaintext)

	err = store.UpsertRecord(ctx, SecretRecord{
		UserID:     uid,
		Kind:       k,
		Ciphertext: ciphertext,
		Last4:      last4,
		CreatedAt:  now,
		UpdatedAt:  now,
	})
	if err != nil {
		return SecretSummary{}, err
	}

	return SecretSummary{
		Kind:      k,
		Last4:     last4,
		UpdatedAt: now,
	}, nil
}

// Get retrieves and decrypts the secret for (userID, kind).
// Returns ("", false, nil) when no secret exists for (userID, kind).
// When AutoRotateOnRead is enabled and the record was sealed under a previous key,
// Get transparently re-encrypts the stored ciphertext with the primary key.
func (v *Vault) Get(ctx context.Context, userID, kind string) (string, bool, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return "", false, err
	}
	k, err := validateKind(kind)
	if err != nil {
		return "", false, err
	}

	box, store, autoRotate, onAutoRotateErr, nowFn, err := v.snapshot()
	if err != nil {
		return "", false, err
	}

	rec, ok, err := store.GetRecord(ctx, uid, k)
	if err != nil || !ok {
		return "", false, err
	}

	dec, err := box.DecryptWithStatus(rec.Ciphertext)
	if err != nil {
		return "", false, &StoredRecordError{Err: err}
	}

	if autoRotate && dec.NeedsReencryption {
		fresh, encErr := box.Encrypt(dec.Plaintext())
		if encErr != nil {
			if onAutoRotateErr != nil {
				onAutoRotateErr(ctx, uid, k, encErr)
			}
		} else if _, updErr := updateCiphertextSafe(ctx, store, uid, k, rec.Ciphertext, fresh, nowFn()); updErr != nil {
			if onAutoRotateErr != nil {
				onAutoRotateErr(ctx, uid, k, updErr)
			}
		}
	}

	return dec.Plaintext(), true, nil
}

// Delete removes the secret for (userID, kind). Returns true if a secret existed and was removed.
func (v *Vault) Delete(ctx context.Context, userID, kind string) (bool, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return false, err
	}
	k, err := validateKind(kind)
	if err != nil {
		return false, err
	}

	_, store, _, _, _, err := v.snapshot()
	if err != nil {
		return false, err
	}

	return store.DeleteRecord(ctx, uid, k)
}

// ListSummaries lists safe summaries (kind, last4, updatedAt) for userID ordered by kind ASC.
// Never decrypts ciphertext. Pass a non-empty kindPrefix (e.g. AIProviderKindPrefix) to scope
// results to a namespace prefix.
func (v *Vault) ListSummaries(ctx context.Context, userID, kindPrefix string) ([]SecretSummary, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return nil, err
	}

	_, store, _, _, _, err := v.snapshot()
	if err != nil {
		return nil, err
	}

	summaries, err := store.ListSummaries(ctx, uid, kindPrefix)
	if err != nil {
		return nil, err
	}
	if len(summaries) <= 1 {
		return summaries, nil
	}
	ordered := make([]SecretSummary, len(summaries))
	copy(ordered, summaries)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].Kind < ordered[j].Kind
	})
	return ordered, nil
}

// Rotate re-encrypts a single sealed envelope with the active primary key if needed.
func (v *Vault) Rotate(sealed string) (string, bool, error) {
	box, _, _, _, _, err := v.snapshot()
	if err != nil {
		return "", false, err
	}
	return box.Rotate(sealed)
}

// RotateForUser re-encrypts all secrets belonging to userID sealed under a previous key.
func (v *Vault) RotateForUser(ctx context.Context, userID string) (RotationReport, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return RotationReport{}, err
	}

	box, store, _, _, nowFn, err := v.snapshot()
	if err != nil {
		return RotationReport{}, err
	}

	if err := ctxErr(ctx); err != nil {
		return RotationReport{}, err
	}
	if _, ok := store.(ConditionalCiphertextUpdater); !ok {
		return RotationReport{}, configErr("ciphertext rotation requires atomic conditional updates")
	}

	if iter, ok := store.(UserRecordIterator); ok {
		return rotateStream(ctx, box, store, nowFn, func(visit func(SecretRecord) error) error {
			return iter.IterateRecordsForUser(ctx, uid, visit)
		})
	}

	records, err := store.ListRecordsForUser(ctx, uid)
	if err != nil {
		return RotationReport{}, err
	}

	return rotateRecords(ctx, box, store, nowFn, records)
}

// RotateAll re-encrypts all secrets across the store sealed under a previous key.
func (v *Vault) RotateAll(ctx context.Context) (RotationReport, error) {
	box, store, _, _, nowFn, err := v.snapshot()
	if err != nil {
		return RotationReport{}, err
	}

	if err := ctxErr(ctx); err != nil {
		return RotationReport{}, err
	}
	if _, ok := store.(ConditionalCiphertextUpdater); !ok {
		return RotationReport{}, configErr("ciphertext rotation requires atomic conditional updates")
	}

	if iter, ok := store.(RecordIterator); ok {
		return rotateStream(ctx, box, store, nowFn, func(visit func(SecretRecord) error) error {
			return iter.IterateRecords(ctx, visit)
		})
	}

	records, err := store.ListAllRecords(ctx)
	if err != nil {
		return RotationReport{}, err
	}

	return rotateRecords(ctx, box, store, nowFn, records)
}

func updateCiphertextSafe(ctx context.Context, store Store, userID, kind, expectedOld, fresh string, updatedAt time.Time) (bool, error) {
	cas, ok := store.(ConditionalCiphertextUpdater)
	if !ok {
		return false, configErr("ciphertext rotation requires atomic conditional updates")
	}
	return cas.UpdateCiphertextIf(ctx, userID, kind, expectedOld, fresh, updatedAt)
}

type rotationAccumulator struct {
	report          RotationReport
	errs            []error
	omittedErrCount int64
}

func (a *rotationAccumulator) recordFailure(err error) {
	a.report.Failed++
	if len(a.errs) < maxRetainedRotationErrors {
		a.errs = append(a.errs, err)
	} else {
		a.omittedErrCount++
	}
}

func (a *rotationAccumulator) process(ctx context.Context, box *SecretBox, store Store, nowFn func() time.Time, rec SecretRecord) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	a.report.Scanned++
	fresh, changed, err := box.Rotate(rec.Ciphertext)
	if err != nil {
		a.recordFailure(err)
		return nil
	}
	if changed {
		updated, err := updateCiphertextSafe(ctx, store, rec.UserID, rec.Kind, rec.Ciphertext, fresh, nowFn())
		if err != nil {
			if ctxErr(ctx) != nil && errors.Is(err, ctxErr(ctx)) {
				a.report.Failed++
				return err
			}
			a.recordFailure(err)
			return nil
		}
		if updated {
			a.report.Rotated++
		} else {
			a.report.Conflicted++
		}
	} else {
		a.report.AlreadyCurrent++
	}
	return nil
}

func (a *rotationAccumulator) finish(terminalErr error) (RotationReport, error) {
	errs := a.errs
	if a.omittedErrCount > 0 {
		errs = append(errs, fmt.Errorf("... and %d more rotation errors omitted", a.omittedErrCount))
	}
	if terminalErr != nil {
		errs = append(errs, terminalErr)
	}
	return a.report, errors.Join(errs...)
}

func rotateStream(ctx context.Context, box *SecretBox, store Store, nowFn func() time.Time, iterate func(visit func(SecretRecord) error) error) (RotationReport, error) {
	var acc rotationAccumulator
	iterErr := iterate(func(rec SecretRecord) error {
		return acc.process(ctx, box, store, nowFn, rec)
	})
	return acc.finish(iterErr)
}

func rotateRecords(ctx context.Context, box *SecretBox, store Store, nowFn func() time.Time, records []SecretRecord) (RotationReport, error) {
	var acc rotationAccumulator
	for _, rec := range records {
		if err := acc.process(ctx, box, store, nowFn, rec); err != nil {
			return acc.finish(err)
		}
	}
	return acc.finish(nil)
}

func (v *Vault) snapshot() (*SecretBox, Store, bool, func(context.Context, string, string, error), func() time.Time, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.box == nil || v.store == nil {
		return nil, nil, false, nil, nil, configErr("vault is not initialized; call Register or NewVault")
	}
	nowFn := v.now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return v.box, v.store, v.autoRotateOnRead, v.onAutoRotateError, nowFn, nil
}

func validateUserID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxUserIDBytes {
		return "", inputErr("user_id must be 1..=%d bytes", maxUserIDBytes)
	}
	if !utf8.ValidString(trimmed) {
		return "", inputErr("user_id must be valid UTF-8")
	}
	return trimmed, nil
}

func validateKind(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxKindBytes {
		return "", inputErr("kind must be 1..=%d bytes", maxKindBytes)
	}
	if !utf8.ValidString(trimmed) {
		return "", inputErr("kind must be valid UTF-8")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", inputErr("kind must not contain control characters")
		}
	}
	return trimmed, nil
}

func validateSecret(raw string) error {
	if raw == "" || len(raw) > maxSecretBytes {
		return inputErr("secret value must be 1..=%d bytes", maxSecretBytes)
	}
	if !utf8.ValidString(raw) {
		return inputErr("secret value must be valid UTF-8")
	}
	return nil
}
