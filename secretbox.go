// Package usersecrets provides an encrypted per-user BYOK secret vault for Laravel Go
// applications with byte-for-byte cryptographic compatibility with laravel-rust-user-secrets
// and ZTS / Better Auth secret-box.ts.
//
// Sealed values use the exact v1.<iv>.<tag>.<ciphertext> envelope (base64url, no padding)
// with AES-256-GCM (96-bit IV, 128-bit tag, empty AAD) and HKDF-SHA256 key derivation
// using an empty salt and info label "zts:user-secrets:v1".
package usersecrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	// SealedVersion is the envelope version prefix matching ZTS / laravel-rust-user-secrets.
	SealedVersion = "v1"

	// HKDFInfo is the HKDF-SHA256 info label matching ZTS secret-box.ts ("zts:user-secrets:v1").
	HKDFInfo = "zts:user-secrets:v1"

	// IVBytes is the AES-256-GCM nonce length in bytes (96-bit IV).
	IVBytes = 12

	// TagBytes is the AES-256-GCM authentication tag length in bytes (128-bit tag).
	TagBytes = 16

	// KeyBytes is the AES-256 key length in bytes.
	KeyBytes = 32

	// AIProviderKindPrefix is the canonical namespace prefix for BYOK AI provider keys.
	AIProviderKindPrefix = "ai-provider:"
)

// ErrorKind categorizes errors returned by usersecrets operations.
type ErrorKind int

const (
	// ErrKindConfig indicates missing or invalid encryption key configuration.
	ErrKindConfig ErrorKind = iota + 1
	// ErrKindFormat indicates a malformed sealed envelope or invalid plaintext.
	ErrKindFormat
	// ErrKindAuthentication indicates AES-GCM authentication tag verification failure.
	ErrKindAuthentication
	// ErrKindInvalidInput indicates invalid user ID, kind, or secret input.
	ErrKindInvalidInput
	// ErrKindRandom indicates a CSPRNG failure when generating an IV.
	ErrKindRandom
)

// Sentinel errors for errors.Is checks.
var (
	ErrConfig         = &Error{Kind: ErrKindConfig, Message: "secret-box configuration error"}
	ErrFormat         = &Error{Kind: ErrKindFormat, Message: "invalid sealed secret format"}
	ErrAuthentication = &Error{Kind: ErrKindAuthentication, Message: "secret authentication failed"}
	ErrInvalidInput   = &Error{Kind: ErrKindInvalidInput, Message: "invalid user secret input"}
	ErrRandom         = &Error{Kind: ErrKindRandom, Message: "failed to generate cryptographic nonce"}
)

// Error is a typed error returned by SecretBox and Vault operations.
// It implements StatusCode() int for idiomatic Laravel HTTP error rendering.
type Error struct {
	Kind    ErrorKind
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "usersecrets error"
}

func (e *Error) Unwrap() error { return e.Err }

// Is matches sentinel *Error values by ErrorKind.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Kind == e.Kind
}

// StatusCode returns the HTTP status code appropriate for this error.
func (e *Error) StatusCode() int {
	switch e.Kind {
	case ErrKindFormat, ErrKindAuthentication, ErrKindInvalidInput:
		return http.StatusUnprocessableEntity
	default:
		return http.StatusInternalServerError
	}
}

// StoredRecordError wraps an error encountered while reading or decrypting a
// persisted secret record. It reports HTTP 500 so HTTP error renderers treat
// corrupted storage or incompatible server key configuration as an internal
// server failure rather than a 422 client input error, while preserving the
// underlying cause for errors.Is and errors.As.
type StoredRecordError struct {
	Err error
}

func (e *StoredRecordError) Error() string {
	if e != nil && e.Err != nil {
		return "failed to read stored user secret: " + e.Err.Error()
	}
	return "failed to read stored user secret"
}

func (e *StoredRecordError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// StatusCode returns http.StatusInternalServerError (500).
func (e *StoredRecordError) StatusCode() int {
	return http.StatusInternalServerError
}

func configErr(format string, args ...any) error {
	return &Error{Kind: ErrKindConfig, Message: "secret-box configuration error: " + fmt.Sprintf(format, args...)}
}

func formatErr(format string, args ...any) error {
	return &Error{Kind: ErrKindFormat, Message: "invalid sealed secret format: " + fmt.Sprintf(format, args...)}
}

func inputErr(format string, args ...any) error {
	return &Error{Kind: ErrKindInvalidInput, Message: "invalid user secret input: " + fmt.Sprintf(format, args...)}
}

// DecryptedSecret pairs decrypted plaintext with whether a previous (rotated) key
// was used to decrypt it. Plaintext is redacted from String, GoString, and JSON output.
type DecryptedSecret struct {
	plaintext         string
	NeedsReencryption bool
}

// Plaintext returns the decrypted plaintext secret.
func (d DecryptedSecret) Plaintext() string {
	return d.plaintext
}

// String redacts the plaintext so accidental logging never leaks secret values.
func (d DecryptedSecret) String() string {
	return fmt.Sprintf("DecryptedSecret{plaintext:[REDACTED], needsReencryption:%t}", d.NeedsReencryption)
}

// GoString redacts the plaintext for %#v formatting.
func (d DecryptedSecret) GoString() string {
	return d.String()
}

// MarshalJSON redacts the plaintext so DecryptedSecret cannot leak into JSON responses.
func (d DecryptedSecret) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf(`{"plaintext":"[REDACTED]","needsReencryption":%t}`, d.NeedsReencryption)), nil
}

// DecodeConfiguredKey decodes a 32-byte key from 64-character hex, standard base64,
// Laravel's "base64:<value>" prefix, or base64url (with or without padding).
// Matches laravel-rust-user-secrets decode_configured_key and ZTS decodeConfiguredKey.
func DecodeConfiguredKey(configuredKey string) ([KeyBytes]byte, error) {
	var zero [KeyBytes]byte
	trimmed := strings.TrimSpace(configuredKey)
	if trimmed == "" {
		return zero, configErr("encryption key must not be empty")
	}

	var decoded []byte
	var err error
	switch {
	case strings.HasPrefix(trimmed, "base64:"):
		decoded, err = decodeBase64Flexible(strings.TrimSpace(strings.TrimPrefix(trimmed, "base64:")))
	case len(trimmed) == KeyBytes*2 && isASCIIHex(trimmed):
		decoded, err = hex.DecodeString(trimmed)
		if err != nil {
			return zero, configErr("invalid hex key: %v", err)
		}
	default:
		decoded, err = decodeBase64Flexible(trimmed)
	}
	if err != nil {
		return zero, err
	}

	if len(decoded) != KeyBytes {
		zeroBytes(decoded)
		return zero, configErr("SECRETS_ENCRYPTION_KEY must decode to exactly %d bytes (got %d)", KeyBytes, len(decoded))
	}

	var key [KeyBytes]byte
	copy(key[:], decoded)
	zeroBytes(decoded)
	return key, nil
}

func isASCIIHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func decodeBase64Flexible(input string) ([]byte, error) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(input); err == nil {
			return decoded, nil
		}
	}
	return nil, configErr("SECRETS_ENCRYPTION_KEY must be 64 hex chars or base64 decoding to 32 bytes")
}

// DeriveHKDFKey derives a 32-byte AES-256-GCM key via HKDF-SHA256 with empty salt
// and info "zts:user-secrets:v1".
//
// Byte-exact equivalent of Rust Hkdf::<Sha256>::new(Some(&[]), secret.as_bytes())
// expanded with "zts:user-secrets:v1" and Node.js:
// hkdfSync("sha256", secret, Buffer.alloc(0), "zts:user-secrets:v1", 32).
func DeriveHKDFKey(secret string) ([KeyBytes]byte, error) {
	var key [KeyBytes]byte
	if secret == "" {
		return key, configErr("HKDF secret input must not be empty")
	}

	derived, err := hkdf.Key(sha256.New, []byte(secret), []byte{}, HKDFInfo, KeyBytes)
	if err != nil || len(derived) != KeyBytes {
		return key, configErr("HKDF key derivation failed")
	}
	copy(key[:], derived)
	zeroBytes(derived)
	return key, nil
}

// SecretBox performs AES-256-GCM authenticated encryption using the v1.<iv>.<tag>.<ciphertext>
// base64url (no-padding) envelope with zero-downtime key rotation support.
// SecretBox is immutable after construction and safe for concurrent use.
type SecretBox struct {
	primary  [KeyBytes]byte
	previous [][KeyBytes]byte
	randSrc  io.Reader
}

// String redacts key material so SecretBox never leaks keys into logs.
func (b *SecretBox) String() string {
	if b == nil {
		return "SecretBox<nil>"
	}
	return fmt.Sprintf("SecretBox{primary:[REDACTED], previousKeysCount:%d}", len(b.previous))
}

// GoString redacts key material for %#v formatting.
func (b *SecretBox) GoString() string {
	return b.String()
}

// NewSecretBox creates a SecretBox from a raw 32-byte AES-256 key.
func NewSecretBox(key [KeyBytes]byte) *SecretBox {
	return &SecretBox{
		primary: key,
		randSrc: rand.Reader,
	}
}

// NewSecretBoxFromSlice creates a SecretBox from a byte slice, verifying it is exactly 32 bytes.
func NewSecretBoxFromSlice(key []byte) (*SecretBox, error) {
	if len(key) != KeyBytes {
		return nil, configErr("secret-box key must be %d bytes (got %d)", KeyBytes, len(key))
	}
	var buf [KeyBytes]byte
	copy(buf[:], key)
	return NewSecretBox(buf), nil
}

// NewSecretBoxFromHKDF creates a SecretBox by deriving a 32-byte key from secret via HKDF-SHA256
// with info "zts:user-secrets:v1", matching ZTS BETTER_AUTH_SECRET and Laravel APP_KEY derivation.
func NewSecretBoxFromHKDF(secret string) (*SecretBox, error) {
	key, err := DeriveHKDFKey(secret)
	if err != nil {
		return nil, err
	}
	return NewSecretBox(key), nil
}

// NewSecretBoxWithPreviousKeys creates a SecretBox with a primary key and ordered previous keys.
// Encryption always uses primary; decryption tries primary first, then each previous key in order.
func NewSecretBoxWithPreviousKeys(primary [KeyBytes]byte, previous [][KeyBytes]byte) *SecretBox {
	dedup := make([][KeyBytes]byte, 0, len(previous))
	for _, k := range previous {
		if keysEqual(k, primary) || containsKey(dedup, k) {
			continue
		}
		dedup = append(dedup, k)
	}
	return &SecretBox{
		primary:  primary,
		previous: dedup,
		randSrc:  rand.Reader,
	}
}

// NewSecretBoxFromConfig builds a SecretBox from Config plus Laravel's APP_KEY and APP_PREVIOUS_KEYS.
//
// Primary key resolution order:
//  1. Config.EncryptionKey (SECRETS_ENCRYPTION_KEY — 64-char hex or base64 decoding to 32 bytes)
//  2. appKey (APP_KEY — derived via HKDF-SHA256 with "zts:user-secrets:v1")
//  3. Config.BetterAuthSecret (BETTER_AUTH_SECRET — derived via HKDF-SHA256)
//
// Fallback decryption keys (for zero-downtime key rotation & ZTS migration):
//   - Config.PreviousKeys (SECRETS_PREVIOUS_KEYS — raw 32-byte keys or "hkdf:<secret>")
//   - Config.BetterAuthSecret (if not already primary)
//   - appKey (if not already primary)
//   - appPreviousKeys (APP_PREVIOUS_KEYS — each derived via HKDF-SHA256)
func NewSecretBoxFromConfig(cfg Config, appKey string, appPreviousKeys []string) (*SecretBox, error) {
	explicitKey := strings.TrimSpace(cfg.EncryptionKey)
	trimmedAppKey := strings.TrimSpace(appKey)
	betterAuthSecret := strings.TrimSpace(cfg.BetterAuthSecret)

	var (
		primary                 [KeyBytes]byte
		usedAppKeyAsPrimary     bool
		usedBetterAuthAsPrimary bool
		err                     error
	)

	switch {
	case explicitKey != "":
		primary, err = DecodeConfiguredKey(explicitKey)
		if err != nil {
			return nil, err
		}
	case trimmedAppKey != "":
		primary, err = DeriveHKDFKey(trimmedAppKey)
		if err != nil {
			return nil, err
		}
		usedAppKeyAsPrimary = true
	case betterAuthSecret != "":
		primary, err = DeriveHKDFKey(betterAuthSecret)
		if err != nil {
			return nil, err
		}
		usedBetterAuthAsPrimary = true
	default:
		return nil, configErr("set SECRETS_ENCRYPTION_KEY, APP_KEY, or BETTER_AUTH_SECRET to enable user secrets encryption")
	}

	var previous [][KeyBytes]byte
	pushUnique := func(candidate [KeyBytes]byte) {
		if keysEqual(candidate, primary) || containsKey(previous, candidate) {
			return
		}
		previous = append(previous, candidate)
	}

	for _, entry := range cfg.PreviousKeys {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		var parsed [KeyBytes]byte
		if strings.HasPrefix(trimmed, "hkdf:") {
			parsed, err = DeriveHKDFKey(strings.TrimPrefix(trimmed, "hkdf:"))
		} else {
			parsed, err = DecodeConfiguredKey(trimmed)
		}
		if err != nil {
			return nil, err
		}
		pushUnique(parsed)
	}

	if !usedBetterAuthAsPrimary && betterAuthSecret != "" {
		k, err := DeriveHKDFKey(betterAuthSecret)
		if err != nil {
			return nil, err
		}
		pushUnique(k)
	}

	if !usedAppKeyAsPrimary && trimmedAppKey != "" {
		k, err := DeriveHKDFKey(trimmedAppKey)
		if err != nil {
			return nil, err
		}
		pushUnique(k)
	}

	for _, prevAppKey := range appPreviousKeys {
		trimmed := strings.TrimSpace(prevAppKey)
		if trimmed == "" {
			continue
		}
		k, err := DeriveHKDFKey(trimmed)
		if err != nil {
			return nil, err
		}
		pushUnique(k)
	}

	return &SecretBox{
		primary:  primary,
		previous: previous,
		randSrc:  rand.Reader,
	}, nil
}

// PreviousKeyCount returns the number of configured fallback decryption keys.
func (b *SecretBox) PreviousKeyCount() int {
	return len(b.previous)
}

// Encrypt encrypts plaintext into a v1.<iv>.<tag>.<ciphertext> base64url envelope
// using a fresh random 96-bit IV from the OS CSPRNG.
func (b *SecretBox) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", formatErr("secret plaintext must not be empty")
	}

	var iv [IVBytes]byte
	src := b.randSrc
	if src == nil {
		src = rand.Reader
	}
	if _, err := io.ReadFull(src, iv[:]); err != nil {
		return "", &Error{Kind: ErrKindRandom, Message: fmt.Sprintf("failed to generate cryptographic nonce: %v", err), Err: err}
	}

	return sealWithIV(b.primary, iv, plaintext)
}

// Decrypt opens a v1.<iv>.<tag>.<ciphertext> envelope, trying the primary key first
// and then each previous key in order.
func (b *SecretBox) Decrypt(sealed string) (string, error) {
	dec, err := b.DecryptWithStatus(sealed)
	if err != nil {
		return "", err
	}
	return dec.Plaintext(), nil
}

// DecryptWithStatus opens a v1.<iv>.<tag>.<ciphertext> envelope and reports whether
// a previous (rotated) key was required so callers can re-encrypt under the primary key.
func (b *SecretBox) DecryptWithStatus(sealed string) (DecryptedSecret, error) {
	env, err := parseEnvelope(sealed)
	if err != nil {
		return DecryptedSecret{}, err
	}

	if plain, ok := openWithKey(b.primary, env); ok {
		return DecryptedSecret{
			plaintext:         plain,
			NeedsReencryption: false,
		}, nil
	}

	for _, prev := range b.previous {
		if plain, ok := openWithKey(prev, env); ok {
			return DecryptedSecret{
				plaintext:         plain,
				NeedsReencryption: true,
			}, nil
		}
	}

	return DecryptedSecret{}, &Error{Kind: ErrKindAuthentication, Message: "secret authentication failed"}
}

// Rotate decrypts sealed and re-encrypts it under the primary key if it was sealed
// with a previous key. When already encrypted with the primary key, Rotate returns
// the original sealed string with changed == false.
func (b *SecretBox) Rotate(sealed string) (rotated string, changed bool, err error) {
	dec, err := b.DecryptWithStatus(sealed)
	if err != nil {
		return "", false, err
	}
	if !dec.NeedsReencryption {
		return sealed, false, nil
	}
	fresh, err := b.Encrypt(dec.Plaintext())
	if err != nil {
		return "", false, err
	}
	return fresh, true, nil
}

// SealWithIV deterministically seals plaintext with an explicit 32-byte key and 12-byte IV.
// Exported for cross-language test vector verification; production code should always use
// SecretBox.Encrypt so every encryption gets a fresh CSPRNG IV.
func SealWithIV(key [KeyBytes]byte, iv [IVBytes]byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", formatErr("secret plaintext must not be empty")
	}
	return sealWithIV(key, iv, plaintext)
}

func sealWithIV(key [KeyBytes]byte, iv [IVBytes]byte, plaintext string) (string, error) {
	if !utf8.ValidString(plaintext) {
		return "", formatErr("secret plaintext must be valid UTF-8")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", configErr("failed to initialize AES-256 cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", configErr("failed to initialize AES-GCM: %v", err)
	}

	// Go's gcm.Seal appends the 16-byte authentication tag to the end of ciphertext.
	// The v1 envelope wire format places <tag> BEFORE <ciphertext>: v1.<iv>.<tag>.<ct>.
	sealed := gcm.Seal(nil, iv[:], []byte(plaintext), nil)
	ctLen := len(sealed) - TagBytes
	ct := sealed[:ctLen]
	tag := sealed[ctLen:]

	return SealedVersion + "." +
		base64.RawURLEncoding.EncodeToString(iv[:]) + "." +
		base64.RawURLEncoding.EncodeToString(tag) + "." +
		base64.RawURLEncoding.EncodeToString(ct), nil
}

type parsedEnvelope struct {
	iv         [IVBytes]byte
	tag        [TagBytes]byte
	ciphertext []byte
}

func parseEnvelope(sealed string) (parsedEnvelope, error) {
	var env parsedEnvelope
	parts := strings.Split(sealed, ".")
	if len(parts) != 4 || parts[0] != SealedVersion {
		return env, formatErr("expected v1.<iv>.<tag>.<ciphertext>")
	}
	if parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return env, formatErr("envelope segments must not be empty")
	}

	ivBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return env, formatErr("invalid base64url IV")
	}
	tagBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return env, formatErr("invalid base64url auth tag")
	}
	ctBytes, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return env, formatErr("invalid base64url ciphertext")
	}

	if len(ivBytes) != IVBytes {
		return env, formatErr("IV must be %d bytes", IVBytes)
	}
	if len(tagBytes) != TagBytes {
		return env, formatErr("auth tag must be %d bytes", TagBytes)
	}

	copy(env.iv[:], ivBytes)
	copy(env.tag[:], tagBytes)
	env.ciphertext = ctBytes
	return env, nil
}

func openWithKey(key [KeyBytes]byte, env parsedEnvelope) (string, bool) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", false
	}

	combined := make([]byte, len(env.ciphertext)+TagBytes)
	copy(combined, env.ciphertext)
	copy(combined[len(env.ciphertext):], env.tag[:])

	plainBytes, err := gcm.Open(nil, env.iv[:], combined, nil)
	zeroBytes(combined)
	if err != nil {
		return "", false
	}
	if !utf8.Valid(plainBytes) {
		zeroBytes(plainBytes)
		return "", false
	}
	plain := string(plainBytes)
	zeroBytes(plainBytes)
	return plain, true
}

func keysEqual(a, b [KeyBytes]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func containsKey(list [][KeyBytes]byte, target [KeyBytes]byte) bool {
	for _, existing := range list {
		if keysEqual(existing, target) {
			return true
		}
	}
	return false
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Last4 safely extracts the last 4 Unicode code points of secret for masked display (e.g. "••••1234").
// Never exposes the full secret when len(runes) > 4.
func Last4(secret string) string {
	runes := []rune(secret)
	if len(runes) <= 4 {
		return string(runes)
	}
	return string(runes[len(runes)-4:])
}

// AIProviderKind returns the canonical ZTS UserSecret.kind for an AI provider (e.g. "ai-provider:openai").
func AIProviderKind(providerID string) string {
	return AIProviderKindPrefix + strings.TrimSpace(providerID)
}

// IsAuthError reports whether err is an authentication failure (wrong key or tampered ciphertext).
func IsAuthError(err error) bool {
	return errors.Is(err, ErrAuthentication)
}
