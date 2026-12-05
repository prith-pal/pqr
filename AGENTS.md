# AGENTS.md — pqr

Instructions for AI coding agents working in this repo.

## Purpose
A single-binary CLI for post-quantum resistant key generation, encryption, and decryption,
plus a thin package that lets Bun and Node run it. Defaults must be safe without flags.

## Project Structure

```text
src/
  src_rust/        the pqr CLI (Cargo builds it via [[bin]] in Cargo.toml)
    main.rs        entry point: parse args, dispatch, no logic
    identity/      key pairs: keygen, key dir, file modes
    recipient/     loading public keys for -r, refusing classical ones
    encrypt/       encrypt text or stdin
    decrypt/       decrypt a file, a pasted message, or stdin
    shared/        used by 2+ domains, no domain knowledge
    tests/cli.rs   integration tests against the real binary
  src_ts/          the @prith-pal/pqr package (Bun and Node), no runtime dependencies
    index.ts       library API: keygen, encrypt, decrypt, decryptText, PqrError
    resolve.ts     finds or downloads the pqr binary (SHA-256 checked)
    bin/pqr.ts     the `pqr` command for package installs
.github/workflows/
  ci.yml         the Rust quality gate (workflow "Rust") on Linux, macOS, and Windows
  ts.yml         the Bun and Node tests (workflow "TypeScript") on Linux
  release.yml    builds release binaries on `v*` tags
```

## Commands

| Task | Command |
|:--|:--|
| Format | `cargo fmt --all` |
| Lint | `cargo clippy --all-targets -- -D warnings` |
| Test (Rust) | `cargo test` |
| Test (Bun) | `cd src/src_ts && bun test` |
| Test (Node) | `cd src/src_ts && bun run test:node` |
| Release build | `cargo build --release` (LTO, one codegen unit, stripped; about 4.5 MB) |

These are the quality gate. README usage and a CHANGELOG `[Unreleased]` line ship in the same change as a feature.

## Conventions
- Prefer plain structs and maps over clever idioms.
- More than 2 params -> one options struct with `..Default::default()`.
- Dispatch on a key -> a lookup table, not an `if/else` chain.
- Passphrases and keys never go in argv. Read them from stdin, files, or the keychain.
  Exception by design: bare `pqr TEXT` (and `pqr -e TEXT`) takes plaintext in argv; the README says stdin is the safe path for secrets.
- The `src/src_ts/` package always passes plaintext and messages through stdin, never argv.
- The `src/src_ts/` package has no runtime dependencies. Use `node:` built-ins so it runs on both Bun and Node.
- No hand-rolled cryptography. All crypto goes through rPGP.
- Never write absolute home paths (`/Users/<name>/…`, `/home/<name>/…`) into the repo.

## Security Rules
- Crypto library: `pgp` (rPGP) 0.21.1 with the `pqc` feature. No hand-rolled crypto.
- `pqc` status: the crate README (<https://docs.rs/crate/pgp/0.21.1/features>, docs/FAQ.md in the crate) says it "implements RFC 9980" and lists ML-KEM-768+X25519 and ML-DSA-65+Ed25519 as implemented. The docs make no separate audit claim for `pqc`: the published security audits in `docs/SECURITY_STATUS.md` (2019, 2024) predate it. Treat `pqc` as a standards-complete but unaudited implementation.
- Two fixed levels, chosen only by `keygen --level` (3 or 5, default 5): OpenPGP v6 key (RFC 9580). Level 5 (default, CNSA 2.0 strength) is primary ML-DSA-87+Ed448 with encryption subkey ML-KEM-1024+X448; level 3 (opt-in) is primary ML-DSA-65+Ed25519 with encryption subkey ML-KEM-768+X25519 (RFC 9980). Message is always SEIPD v2 (AES-256 OCB). The level table lives in `identity/mod.rs`; `-r` accepts either subkey type.
- Recipients without an ML-KEM-768 or ML-KEM-1024 subkey are refused (a classical key would expose the session key). An expired or revoked encryption subkey is refused too (exit 1).
- Key files: `<key dir>/keys/<identity>.key` (mode 0600) and `.pub` (mode 0644). Modes are Unix only (`#[cfg(unix)]`); on Windows the user profile's ACLs keep them private. The MVP secret key has no passphrase.
- Decrypt (`-d`, with a file, a pasted message, or stdin) buffers and authenticates the whole message before printing, so a failure never leaks partial plaintext.
- Decrypt refuses any message with a compressed data packet (exit 3, `compressed messages are not supported`), because decompression has no output limit and pqr never writes compressed messages.
- Exit codes (decrypt): 0 ok, 1 usage or IO, 2 not encrypted for this key, 3 authentication failure (tampered, truncated, or malformed).
- Downloaded release binaries are checked against their `.sha256` file; a mismatch is refused.

## Testing
- `src/src_rust/tests/cli.rs` runs the real binary against a `tempfile` `PQR_DIR`. It never touches the real config dir.
- `src/src_ts/test/` runs the package against `PQR_BIN=../../../target/debug/pqr` and a temp key dir; build with `cargo build` first.
- `src/src_ts/test-node/smoke.js` runs the built `dist/` on Node.
