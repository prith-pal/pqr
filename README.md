<div align="center">

# pqr

**Post-quantum resistant encryption from your terminal.**

[![Rust](https://github.com/prith-pal/pqr/actions/workflows/ci.yml/badge.svg)](https://github.com/prith-pal/pqr/actions/workflows/ci.yml)
[![TypeScript](https://github.com/prith-pal/pqr/actions/workflows/ts.yml/badge.svg)](https://github.com/prith-pal/pqr/actions/workflows/ts.yml)
[![Bun](https://img.shields.io/badge/Bun-1.2%2B-6abf40.svg?logo=bun)](https://bun.sh)
[![Agentic](https://img.shields.io/badge/built%20with-AI%20agents-6abf40.svg)](AGENTS.md)

</div>

pqr is a single Rust binary. It takes about 4.5 MB on disk and under 5 MB of memory to encrypt a message
(numbers from a release build on an Apple Silicon Mac; see [Size and speed](#size-and-speed)).
It also comes as a TypeScript package for Bun and Node, for people who want to install it with their JS tooling
or call it from code. See [src/src_ts/README.md](src/src_ts/README.md).

It works on macOS, Linux, and Windows (native or WSL).

pqr makes a key, encrypts text with it, and decrypts it again. There are no algorithms to pick
and no keyrings to manage. Under the hood it's standard OpenPGP with the new post-quantum algorithms,
so a message you encrypt today stays private even if someone records it and waits for a quantum computer.

On Dec 2, 2026, the NSA [advised an immediate move to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) and named CNSA 2.0 as the priority.
pqr's keys are at CNSA 2.0 strength by default (ML-KEM-1024 and ML-DSA-87).
Every key is a hybrid, so a message stays safe as long as either the post-quantum half or the classical half holds.
`pqr keygen --level 3` makes the smaller keys that match OpenSSH and Cloudflare, which every RFC 9980 tool must support.

> [!NOTE]
> pqr is new, and its commands may still change.

## Install

**With Rust:**

```sh
cargo install --locked pqr
```

No Rust yet? This installs it first with [rustup](https://rustup.rs), the official installer, and skips that step if `cargo` is already there:

```sh
command -v cargo >/dev/null || { curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && . "$HOME/.cargo/env"; }
cargo install --locked pqr
```

**With Bun** (1.2 or newer):

```sh
bun add -g @prith-pal/pqr
```

**With Node** (22.18 or newer):

```sh
npm i -g @prith-pal/pqr
```

Pick one. Neither needs Rust: on first run, pqr downloads a prebuilt binary for your machine.

There's nothing else to install. The post-quantum crypto is built into the pqr binary itself,
so it doesn't depend on OpenSSL or on your Node or Bun version.

**Build it yourself** (if you'd rather not run a prebuilt binary):

```sh
git clone https://github.com/prith-pal/pqr && cd pqr
cargo build --release --locked    # the binary is target/release/pqr
cargo install --path . --locked   # or put it on your PATH as `pqr`
```

The Bun and Node package uses a `pqr` it finds on your `PATH` before it ever downloads one,
so installing it this way first means nothing gets downloaded. You can also point it at a
specific binary with `PQR_BIN=/path/to/pqr`. Each prebuilt release also ships a `.sha256` file,
and the package refuses any download that doesn't match it.

## Quick start

```sh
pqr keygen                                 # make your key, saved in ~/.config/pqr/keys/
pqr "Begun, the Clone War has." > msg.pgp  # encrypt
pqr -d msg.pgp                             # decrypt -> Begun, the Clone War has.
```

`pqr keygen` saves two files: `main.key` (your secret key, keep it private) and `main.pub`
(the public half, fine to share). It also prints the public half so you can copy it.

That's it. Only your key can open `msg.pgp`.

### More examples

```sh
pqr "Begun, the Clone War has."         # encrypt (the default)
pqr -e "Begun, the Clone War has."      # same thing, spelled out
pqr < secret.txt > secret.pgp           # encrypt a file
pqr -d f.pgp                            # decrypt a file
pqr -d "<pasted message>"               # decrypt a message someone pasted to you
pqr -d "$(pqr 'Do or do not.')"         # round trip in one line
cat f.pgp | pqr -d                      # decrypt from a pipe
echo "Use the Force." | pqr | pqr -d    # pipes work both ways
pqr keygen -i work                      # make a second key called "work"
pqr keygen -i small --level 3           # smaller level 3 key (ML-KEM-768, ML-DSA-65)
pqr -d -i work f.pgp                    # use it; flags go in any order
```

Writing a script? `pqr -e` does the same thing as plain `pqr`, so you can build the command
as `pqr -e ...` or `pqr -d ...`. You can't use both flags at once.

## Keep secrets out of your shell history

Anything you type after `pqr` shows up in your shell history and in `ps` while it runs.
For real secrets, pipe them in or use a file:

```sh
pqr < password.txt
```

## Send a secret to a server

Say you want to get a `.env` file onto a server without it ever sitting around in plain text.
Make a key on the server, bring its public half home, and encrypt with that:

```sh
# 1. Install pqr on the server and make its key. The public key lands on your laptop as server.pub
ssh server 'cargo install --locked pqr && pqr keygen' > server.pub

# 2. On your laptop, encrypt for the server
pqr -r server.pub < .env > env.pgp

# 3. Send it over and decrypt it there
scp env.pgp server:~/ && ssh server 'pqr -d ~/env.pgp > ~/app/.env'
```

The server's secret key never leaves the server, so `env.pgp` is safe to keep in git or paste into a chat.

Whoever has the secret key (`.key`) can decrypt. Whoever has the public key (`.pub`) can only encrypt.
Both machines need pqr installed.

If the server says `pqr: command not found`, its non-interactive shell didn't load your profile.
Use `~/.cargo/bin/pqr` in those commands instead. If the server doesn't have Rust, run the two
[Install](#install) lines there first.

## Back up a server so only your laptop can read it

This is the same idea in reverse. The server encrypts with your laptop's public key:

```sh
pqr keygen > laptop.pub
scp laptop.pub server:~/
ssh server 'pqr -r ~/laptop.pub < /var/backups/db.sql' > db.sql.pgp
pqr -d db.sql.pgp > db.sql
```

If someone steals the server or its backup disk, all they get is ciphertext.

### What about SSH itself?

pqr protects the files. SSH protects the connection. Since OpenSSH 10, SSH uses a post-quantum
key exchange (`mlkem768x25519-sha256`) by default
([release notes](https://www.openssh.com/txt/release-10.0)), but not every build puts it first.
Check yours:

```sh
ssh -G yourserver | grep kexalgorithms
```

If the list doesn't start with `mlkem768x25519-sha256`, add this to the top of `~/.ssh/config`:

```
Host *
    KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512
```

The `^` moves those two to the front and keeps everything else as a fallback, so older servers still connect.

## Use it from TypeScript

The same package works as a library on Node or Bun. It has no dependencies, and plaintext goes to pqr through stdin.

```ts
import { keygen, encrypt, decryptText } from "@prith-pal/pqr";

await keygen();                                  // your key, saved in ~/.config/pqr/keys/
const note = await encrypt("API_TOKEN=yoda");    // only your key can open it
console.log(await decryptText(note));            // API_TOKEN=yoda

// Or encrypt for a server, using the path to its public key file
const forServer = await encrypt("API_TOKEN=yoda", { recipient: "./keys/server.pub" });
const fromEnv = await encrypt("API_TOKEN=yoda", { recipient: process.env.SERVER_PUB }); // or the key text itself, e.g. from an env var
```

See [src/src_ts/README.md](src/src_ts/README.md) for the full API.

## Size and speed

Measured on an Apple M4 Max with macOS 26.7.2 and Rust 1.92, using a release build. Each operation ran 5 times; the table shows the median.

| Operation | Peak memory | Time |
|:--|--:|--:|
| Binary size on disk | 4.5 MB | n/a |
| `pqr keygen` (level 5, the default) | 4.8 MB | under 0.01 s |
| `pqr keygen --level 3` | 4.7 MB | under 0.01 s |
| Encrypt a short message | 4.1 MB | under 0.01 s |
| Decrypt that message | 4.6 MB | under 0.01 s |
| Encrypt a 10 MB file | 40.0 MB | 0.19 s |
| Decrypt that 10 MB file | 30.5 MB | 0.19 s |

Level 5 keys cost bytes, not time. The `.pub` file is 25,576 bytes at level 5 and 18,503 at level 3, and a short armored message is 2,511 bytes at level 5 and 1,829 at level 3 (about 680 fewer). Encrypting a 10 MB file takes 0.20 s at level 5 and 0.19 s at level 3.
You can encrypt to a level 3 key from a level 5 key and the other way around.

Decrypt holds the whole message in memory before it prints anything, so memory grows with file size.
This is deliberate: a tampered message never prints partial plaintext.

To reproduce, build with `cargo build --release`, point `PQR_DIR` at a scratch folder, and wrap each command in `/usr/bin/time -l` (macOS reports "maximum resident set size" in bytes):

```sh
export PQR_DIR=$(mktemp -d)
head -c 10000000 /dev/urandom > big.bin
/usr/bin/time -l pqr keygen
/usr/bin/time -l pqr "Begun, the Clone War has." > msg.pgp
/usr/bin/time -l pqr -d msg.pgp
/usr/bin/time -l pqr -e < big.bin > big.pgp
/usr/bin/time -l pqr -d big.pgp > /dev/null
```

## Reference

| Command | What it does |
|:--|:--|
| `pqr keygen` | Makes your key. It won't overwrite one that already exists. |
| `pqr keygen --level 3` (or `-l 3`) | Makes a smaller level 3 key (ML-KEM-768 and ML-DSA-65). Only 5 (the default) and 3 are accepted. |
| `pqr TEXT` or `pqr -e TEXT` | Encrypts `TEXT` (or stdin) with your key. |
| `pqr -r KEY TEXT` | Encrypts for someone else. `KEY` is a public key file, or the key text itself. |
| `pqr -d FILE` | Decrypts a file, a pasted message, or stdin. |
| `-i NAME` | Uses a different key than `main`, for `keygen`, encrypt, or `-d`. |

Your keys live in `~/.config/pqr/keys` (or `$XDG_CONFIG_HOME/pqr/keys`, or `$PQR_DIR/keys` if you set it).
Each key is a pair of files: `main.key` (secret, readable only by you) and `main.pub` (fine to share).

When decryption fails, pqr prints nothing and exits with a code that tells you why:

| Code | Meaning |
|:--|:--|
| 0 | Worked |
| 1 | Bad arguments, or a file couldn't be read |
| 2 | This message wasn't encrypted for your key |
| 3 | The message was changed or cut off |

### Under the hood

pqr offers two fixed levels and no other algorithm choices:

- OpenPGP v6 keys ([RFC 9580](https://www.rfc-editor.org/rfc/rfc9580))
- Level 5 (default, CNSA 2.0 strength): ML-KEM-1024 + X448 for encryption and ML-DSA-87 + Ed448 for signing
- Level 3 (`pqr keygen --level 3`): ML-KEM-768 + X25519 for encryption and ML-DSA-65 + Ed25519 for signing,
  the level every RFC 9980 implementation must support ([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980))
- Messages are encrypted and authenticated together (SEIPD v2)

Each algorithm is paired with a classical one, so a break in either still leaves the other.
pqr refuses public keys that don't have a post-quantum part, because encrypting for one would undo the point.

The crypto comes from [rPGP](https://github.com/rpgp/rpgp) with its `pqc` feature.
rPGP has been audited, but its post-quantum code is newer than those audits.

> [!WARNING]
> Your secret key isn't password-protected yet. Only its file permissions keep other users out.
> Passphrase support is next.

## Development

The Rust CLI lives in `src/src_rust`, and the TypeScript package lives in `src/src_ts`. These are the same checks CI runs:

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test

cargo build                                   # the TypeScript tests run this debug binary
cd src/src_ts && bun test && bun run test:node
```

`cargo build --release` makes the small, stripped binary in `target/release/pqr`.

This repo is built with AI coding agents. [AGENTS.md](AGENTS.md) has the rules they follow,
and [CONTRIBUTING.md](CONTRIBUTING.md) covers commits and pull requests.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
