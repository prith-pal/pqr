export type PqrReason = "usage" | "not-for-this-key" | "tampered" | "unknown";

export type KeyOptions = { identity?: string; dir?: string };
export type KeygenOptions = KeyOptions & {
  /** 5 (default): CNSA 2.0 strength, ML-DSA-87 + ML-KEM-1024. 3: smaller keys, ML-DSA-65 + ML-KEM-768. */
  level?: 3 | 5;
};
export type EncryptOptions = KeyOptions & {
  /** A public key file path, or the key text itself (e.g. from an env var). Replaces `identity`. */
  recipient?: string;
};

export class PqrError extends Error {
  code: number;
  reason: PqrReason;
  constructor(code: number, stderr: string);
}

export const keygen: (opts?: KeygenOptions) => Promise<string>;
export const encrypt: (input: string | Uint8Array, opts?: EncryptOptions) => Promise<string>;
export const decrypt: (message: string | Uint8Array, opts?: KeyOptions) => Promise<Uint8Array>;
export const decryptText: (message: string | Uint8Array, opts?: KeyOptions) => Promise<string>;
