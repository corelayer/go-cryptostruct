# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

`go-cryptostruct` is a Go library that encrypts/decrypts selected struct fields for serialization. You define two parallel struct types — a "decrypted" (plaintext) type and an "encrypted" (ciphertext) type — and the library transforms between them field-by-field based on a `secure:"true"` struct tag. It relies entirely on `reflect` to walk struct fields at runtime; there is no code generation.

## Commands

```bash
go build ./...                                   # build
go test ./pkg/cryptostruct/                      # run the test suite
go test -cover ./pkg/cryptostruct/               # with coverage (~90%)
go test -run TestRoundTripSimple ./pkg/cryptostruct/   # run a single test
go run ./examples/encrypt                        # run the end-to-end round-trip example
```

Tests live in `package cryptostruct` (white-box), so they exercise unexported helpers (`getTags`, `parseTag`, `convertValueToHexString`, `getCipherSuite`, …) directly. Shared plaintext/encrypted struct fixtures used by the encrypter/decrypter tests are defined once in `fixtures_test.go`; reuse them rather than redefining pairs per test. CI runs only CodeQL security analysis (`.github/workflows/codeql.yml`); there is no lint/test CI. There is no Makefile.

## Architecture

All library code lives in `pkg/cryptostruct/`. The `examples/` module is a consumer demonstrating the required pattern.

### The paired-struct contract

For every plaintext type the consumer must define a matching encrypted type. The two are linked through `TransformConfig{Decrypted, Encrypted any}`, returned by the consumer's `GetTransformConfig()` method. Field-type rules that the library depends on (violating them causes reflect panics at runtime, not compile errors):

- Field **names** must match between the two structs.
- Encrypted fields that hold `secure:"true"` scalars become `string` on the encrypted struct (hex-encoded ciphertext), regardless of the plaintext type (e.g. plaintext `int Count` → encrypted `string Count`; `[]int` → `[]string`).
- Non-secure fields keep identical types on both structs and are copied verbatim.
- The encrypted struct **must** contain a `CryptoParams` field named exactly `CryptoParams` — the encrypter writes into it by name (`tmp.FieldByName("CryptoParams")`), and the decrypter skips it when rebuilding plaintext.

See `examples/data/decrypted.go` and `examples/data/encrypted.go` for a complete, nested example.

### Interfaces (`transformer.go`)

- `EncryptTransformer` — `GetTransformConfig() TransformConfig`. Implemented by plaintext types; drives encryption.
- `DecryptTransformer` — embeds `EncryptTransformer` plus `GetCryptoParams() CryptoParams`. Implemented by encrypted types; supplies the params needed to decrypt.

An embedded struct field is treated as a nested transformable (rather than an opaque value to encrypt) when its type *implements the relevant interface* — checked via `fieldType.Implements(...)` in `encryptFields`/`decryptFields`. This is the mechanism for recursion into nested structs and slices of structs.

### Transform flow

- `encrypter.go` / `decrypter.go` — the two `Transform` methods are near-mirror images. Each builds a fresh output struct via reflection, iterates input fields, and for each field either copies it (tag disabled), recurses (field type implements the interface → `encryptStruct`/`decryptStruct` with a freshly-generated `CryptoParams` per nested struct), or encrypts/decrypts the scalar. Slices are handled by dedicated `encryptSlice`/`decryptSlice` helpers.
- `tag.go` — `getTags` reads the `secure` tag off every field via reflection; only `secure:"true"` enables transformation. Any other value (or absent tag) means copy-through.
- `convertors.go` — `convertValueToHexString` / `convertHexStringToValue` bridge Go values ↔ hex strings around the cipher. **Only `int` and `string` kinds are handled**; every other kind falls through the `default` and is treated as a string. Adding support for more field types (other int widths, bool, float) means extending both functions in tandem. `getEmbeddedTransformConfig` here pulls the `TransformConfig` off a nested field via reflected method call.

### Crypto (`cryptoParams.go`)

- Encryption uses `github.com/minio/sio` (DARE format) with either `AES_256_GCM` or `CHACHA20_POLY1305`.
- Per-encryption a random 32-byte `Nonce` is generated and stored (hex) in `CryptoParams`; the actual encryption key is derived with HKDF-SHA256 from `(masterKey, nonce)`. The nonce travels with the ciphertext (in `CryptoParams`) so decryption can re-derive the same key.
- **Key handling caveat:** the top-level `Encrypt`/`Decrypt` convenience functions in `encrypter.go`/`decrypter.go` do `hex.EncodeToString([]byte(key))` on the raw key string, whereas `NewEncrypter`/`NewDecrypter` expect an already-hex-encoded master key. The examples call `NewEncrypter` with a pre-hex-encoded key. Match whichever entry point you use — mixing them yields a wrong key and a decrypt failure.
- Nested structs each get their own freshly-generated `CryptoParams` (new nonce) during encryption.

### Usage shape

Either call the package-level `Encrypt(key, cryptoParams, data)` / `Decrypt(key, data)`, or construct `NewEncrypter(...).Transform(...)` / `NewDecrypter(...).Transform(...)` directly (see `examples/encrypt/main.go`). Encryption returns the `Encrypted` type as `any`; decryption returns the `Decrypted` type as `any` — callers type-assert back.
