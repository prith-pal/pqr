# @prith-pal/pqr

Post-quantum encryption from Node or Bun, with no dependencies. This package runs the [pqr](https://github.com/prith-pal/pqr) binary for you.
If the binary isn't installed, it downloads a prebuilt one, so you don't need Rust.

## Install

**With Bun** (1.2 or newer):

```sh
bun add -g @prith-pal/pqr
```

**With Node** (22.18 or newer):

```sh
npm i -g @prith-pal/pqr
```

Pick one. Either gives you the `pqr` command and the library, on macOS, Linux, or Windows (native or WSL).

## Command line

The command is the same as the Rust one. See the [main README](../README.md) for every example.

```sh
pqr keygen                         # make your key
pqr "Begun, the Clone War has."    # encrypt
pqr -d msg.pgp                     # decrypt
```

## Library

```ts
import { keygen, encrypt, decryptText } from "@prith-pal/pqr";

await keygen();                                  // your key, saved in ~/.config/pqr/keys/
const note = await encrypt("API_TOKEN=yoda");    // only your key can open it
console.log(await decryptText(note));            // API_TOKEN=yoda

// Or encrypt for a server, using the path to its public key file.
// Only the server can decrypt this one.
const forServer = await encrypt("API_TOKEN=yoda", { recipient: "./keys/server.pub" });
const fromEnv = await encrypt("API_TOKEN=yoda", { recipient: process.env.SERVER_PUB }); // or the key text itself, e.g. from an env var
```

| Function | Returns |
|:--|:--|
| `keygen({ identity?, level?, dir? })` | The armored public key. `level` is 5 (default, CNSA 2.0 strength) or 3 (smaller keys, ML-DSA-65 + ML-KEM-768). |
| `encrypt(input, { recipient?, identity?, dir? })` | An armored message. `recipient` is a public key file path, or the key text itself (e.g. from an env var). |
| `decrypt(message, { identity?, dir? })` | The plaintext as a `Uint8Array`. |
| `decryptText(message, { identity?, dir? })` | The plaintext as a string. |

`dir` sets where keys live (the `PQR_DIR` variable). Plaintext and messages go to pqr through stdin, never through arguments,
so they don't show up in `ps`.

Failures throw a `PqrError` with the exit code, a reason, and pqr's own message:

| `code` | `reason` | Meaning |
|:--|:--|:--|
| 1 | `usage` | Bad arguments, or no key yet. |
| 2 | `not-for-this-key` | The message was encrypted for a different key. |
| 3 | `tampered` | The message was changed or cut off. |

## Building from source

The published files are plain JavaScript in `dist/`, built from the TypeScript with `bun run build`.
`bun test` runs the Bun tests, and `bun run test:node` builds and runs a smoke test on Node. Both expect a debug build of pqr (`cargo build`) in the repo root.

## How the binary is found

1. `$PQR_BIN`, if set.
2. A `pqr` on your `PATH` (never this package's own command).
3. A cached download in `~/.cache/pqr/<version>/pqr` (`pqr.exe` on Windows).
4. A download from the GitHub Release for this version (`darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64`, or `windows-x64`).
   The SHA-256 is checked first, and pqr refuses the file if it doesn't match.

On any other platform, or if the download fails, you get an error with the `cargo install --locked` command.

## License

MIT OR Apache-2.0.
