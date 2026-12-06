# laravel-go-user-secrets

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-user-secrets.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-user-secrets)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Encrypted per-user BYOK secret vault for Laravel for Go: wire-compatible AES-256-GCM + HKDF-SHA256 envelopes, safe last4 summaries, and zero-downtime key rotation.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-user-secrets
```

## Key Features

- Byte-for-byte compatible with `laravel-rust-user-secrets` and `kitze-secret-box` (`HKDF-SHA256` + `v1.<iv>.<tag>.<ct>` AES-256-GCM).
- Safe `last4` secret summaries so plaintext API keys never leave the server after storage.
- Automatic `APP_KEY` fallback and zero-downtime multi-key rotation (`NewSecretBoxWithPreviousKeys`, `Rotate`).
- Pluggable `Store` interface with built-in `MemoryStore` for tests.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-user-secrets"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			usersecrets.New(),
		},
	}
}

// Retrieve inside any handler:
// vault := usersecrets.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
