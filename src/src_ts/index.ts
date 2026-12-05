// Library API: runs the pqr binary with node:child_process. Plaintext and messages go through stdin, never argv.
import { spawn } from "node:child_process";
import { resolveBinary } from "./resolve.ts";

export type PqrReason = "usage" | "not-for-this-key" | "tampered" | "unknown";

export type KeyOptions = { identity?: string; dir?: string };
export type KeygenOptions = KeyOptions & { level?: 3 | 5 };
export type EncryptOptions = KeyOptions & {
  // A public key file path, or the key text itself (e.g. from an env var). Replaces `identity`.
  recipient?: string;
};

const REASONS: Record<number, PqrReason> = {
  1: "usage",
  2: "not-for-this-key",
  3: "tampered",
};

export class PqrError extends Error {
  code: number;
  reason: PqrReason;
  constructor(code: number, stderr: string) {
    super(stderr.trim() || `pqr exited with code ${code}`);
    this.name = "PqrError";
    this.code = code;
    this.reason = REASONS[code] ?? "unknown";
  }
}

const toBytes = (input: string | Uint8Array): Uint8Array =>
  typeof input === "string" ? new TextEncoder().encode(input) : input;

const run = (args: string[], stdin: Uint8Array, dir?: string): Promise<Uint8Array> =>
  new Promise((resolveRun, reject) => {
    resolveBinary().then((bin) => {
      // Stdin is a pipe, so secrets never appear in argv.
      const proc = spawn(bin, args, {
        stdio: ["pipe", "pipe", "pipe"],
        env: { ...process.env, PQR_SHIM: "1", ...(dir ? { PQR_DIR: dir } : {}) },
      });
      const out: Buffer[] = [];
      let err = "";
      proc.stdout.on("data", (chunk: Buffer) => out.push(chunk));
      proc.stderr.on("data", (chunk: Buffer) => (err += chunk));
      proc.on("error", reject);
      proc.on("close", (code) => {
        if (code === 0) return resolveRun(new Uint8Array(Buffer.concat(out)));
        reject(new PqrError(code ?? 1, err));
      });
      proc.stdin.on("error", () => {}); // pqr may exit before reading all input; its exit code explains why
      proc.stdin.end(stdin);
    }, reject);
  });

const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

const identityArgs = (identity?: string): string[] => (identity ? ["-i", identity] : []);

export const keygen = async (opts: KeygenOptions = {}): Promise<string> =>
  text(
    await run(
      ["keygen", ...identityArgs(opts.identity), ...(opts.level ? ["--level", String(opts.level)] : [])],
      new Uint8Array(),
      opts.dir,
    ),
  );

export const encrypt = async (
  input: string | Uint8Array,
  opts: EncryptOptions = {},
): Promise<string> => {
  if (opts.recipient && opts.identity) {
    throw new PqrError(1, "use either recipient or identity, not both");
  }
  const who = opts.recipient ? ["-r", opts.recipient] : identityArgs(opts.identity);
  return text(await run(["-e", ...who], toBytes(input), opts.dir));
};

export const decrypt = (message: string | Uint8Array, opts: KeyOptions = {}): Promise<Uint8Array> =>
  run(["-d", ...identityArgs(opts.identity)], toBytes(message), opts.dir);

export const decryptText = async (
  message: string | Uint8Array,
  opts: KeyOptions = {},
): Promise<string> => text(await decrypt(message, opts));
