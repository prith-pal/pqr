# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

- Add `pqr keygen`, text and stdin encryption (`-i`, `-r`), and `pqr -d` decryption with a post-quantum OpenPGP profile (v6, ML-DSA-65+Ed25519, ML-KEM-768+X25519, SEIPD v2).
- Add `pqr keygen --level 5` (also `-l 5`) for CNSA 2.0 strength keys (ML-DSA-87+Ed448, ML-KEM-1024+X448), and the TypeScript `keygen({ level: 5 })` option. `-r` and decrypt accept both levels; level 3 stays the default.
- Build and run on Windows: a `windows-x64` release binary, and the TypeScript package fetches `pqr.exe` there.
- Shrink the release binary with LTO, one codegen unit, and symbol stripping.
- Accept a public key as text for `-r` and the TypeScript `recipient` option, as well as a file path.
- Harden the TypeScript package's binary download: it unpacks only the `pqr` file, refuses a symlinked one, and never chmods a file outside the cache.
