import { beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PqrError, decrypt, decryptText, encrypt, keygen } from "../index.ts";

const BIN = resolve(import.meta.dir, "../../../target/debug/pqr");
const SHIM = resolve(import.meta.dir, "../bin/pqr.ts");

const tempDir = (): string => mkdtempSync(join(tmpdir(), "pqr-bun-"));

const failure = async (run: () => Promise<unknown>): Promise<PqrError> => {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(PqrError);
    return error as PqrError;
  }
  throw new Error("expected PqrError");
};

beforeAll(() => {
  process.env.PQR_BIN = BIN;
});

describe("library", () => {
  test("keygen, encrypt, decryptText round trip", async () => {
    const dir = tempDir();
    const pub = await keygen({ dir });
    expect(pub).toStartWith("-----BEGIN PGP PUBLIC KEY BLOCK-----");
    const message = await encrypt("Begun, the Clone War has.", { dir });
    expect(message).toStartWith("-----BEGIN PGP MESSAGE-----");
    expect(await decryptText(message, { dir })).toBe("Begun, the Clone War has.");
  });

  test("keygen level 3 round trip and cross-level recipient", async () => {
    const dir = tempDir();
    const pub = await keygen({ dir, level: 3 });
    expect(pub).toStartWith("-----BEGIN PGP PUBLIC KEY BLOCK-----");
    const message = await encrypt("Do or do not.", { dir });
    expect(await decryptText(message, { dir })).toBe("Do or do not.");
    const other = tempDir();
    const pub5 = await keygen({ dir: other });
    expect(pub5.length).toBeGreaterThan(pub.length);
    const mixed = await encrypt("Try not.", { dir, recipient: pub5 });
    expect(await decryptText(mixed, { dir: other })).toBe("Try not.");
  });

  test("binary data survives decrypt", async () => {
    const dir = tempDir();
    await keygen({ dir });
    const data = new Uint8Array([0, 255, 10, 13, 0, 1, 128]);
    const back = await decrypt(await encrypt(data, { dir }), { dir });
    expect(Array.from(back)).toEqual(Array.from(data));
  });

  test("secrets are not passed in argv", async () => {
    const dir = tempDir();
    await keygen({ dir });
    // A text that would be a flag if it reached argv: stdin delivery makes it plain data.
    const message = await encrypt("-d --decrypt -i", { dir });
    expect(await decryptText(message, { dir })).toBe("-d --decrypt -i");
  });

  test("recipient round trip between two dirs", async () => {
    const server = tempDir();
    const laptop = tempDir();
    writeFileSync(join(laptop, "server.pub"), await keygen({ dir: server }));
    const message = await encrypt("API_TOKEN=yoda", {
      dir: laptop,
      recipient: join(laptop, "server.pub"),
    });
    expect(await decryptText(message, { dir: server })).toBe("API_TOKEN=yoda");
  });

  test("recipient given as key text", async () => {
    const server = tempDir();
    const laptop = tempDir();
    const publicKey = await keygen({ dir: server });
    const message = await encrypt("API_TOKEN=yoda", { dir: laptop, recipient: publicKey });
    expect(await decryptText(message, { dir: server })).toBe("API_TOKEN=yoda");
  });

  test("named identities", async () => {
    const dir = tempDir();
    await keygen({ dir, identity: "work" });
    const message = await encrypt("hi", { dir, identity: "work" });
    expect(await decryptText(message, { dir, identity: "work" })).toBe("hi");
  });

  test("a tampered message throws reason tampered", async () => {
    const dir = tempDir();
    await keygen({ dir });
    const raw = await encrypt("tamper target ".repeat(20), { dir });
    const mid = Math.floor(raw.length / 2);
    const at = [...raw].findIndex((ch, i) => i > mid && /[A-Za-z]/.test(ch));
    const flipped = raw.slice(0, at) + (raw[at] === "A" ? "B" : "A") + raw.slice(at + 1);
    const error = await failure(() => decrypt(flipped, { dir }));
    expect(error.code).toBe(3);
    expect(error.reason).toBe("tampered");
  });

  test("a message for another key throws not-for-this-key", async () => {
    const dir = tempDir();
    await keygen({ dir });
    await keygen({ dir, identity: "other" });
    const message = await encrypt("not yours", { dir, identity: "other" });
    const error = await failure(() => decrypt(message, { dir }));
    expect(error.code).toBe(2);
    expect(error.reason).toBe("not-for-this-key");
  });

  test("a missing key throws reason usage with the stderr text", async () => {
    const error = await failure(() => encrypt("x", { dir: tempDir() }));
    expect(error.code).toBe(1);
    expect(error.reason).toBe("usage");
    expect(error.message).toContain("pqr keygen");
  });
});

describe("bin shim", () => {
  const shim = (args: string[], dir: string, stdin?: string) =>
    Bun.spawn(["bun", SHIM, ...args], {
      stdin: stdin === undefined ? "ignore" : new Blob([stdin]),
      stdout: "pipe",
      stderr: "pipe",
      env: { ...process.env, PQR_BIN: BIN, PQR_DIR: dir },
    });

  test("passes args, stdin, and a zero exit code through", async () => {
    const dir = tempDir();
    const gen = shim(["keygen"], dir);
    expect(await gen.exited).toBe(0);
    const enc = shim(["-e"], dir, "through the shim");
    const message = await new Response(enc.stdout).text();
    expect(await enc.exited).toBe(0);
    const dec = shim(["-d"], dir, message);
    expect(await new Response(dec.stdout).text()).toBe("through the shim");
    expect(await dec.exited).toBe(0);
  });

  test("passes a failing exit code and stderr through", async () => {
    const proc = shim(["-d", "no-such-file.pgp"], tempDir());
    expect(await proc.exited).toBe(1);
    expect(await new Response(proc.stderr).text()).toContain("run: pqr keygen");
  });
});

describe("shim guard", () => {
  test("the library and the command both set PQR_SHIM=1 in the child env", async () => {
    const dir = tempDir();
    const fake = join(dir, "fake-pqr");
    writeFileSync(fake, "#!/bin/sh\nprintf %s \"$PQR_SHIM\"\n", { mode: 0o755 });
    const saved = process.env.PQR_BIN;
    process.env.PQR_BIN = fake;
    try {
      expect(await keygen({ dir })).toBe("1");
      const out = Bun.spawnSync(["bun", SHIM], { env: { ...process.env, PQR_BIN: fake } });
      expect(out.stdout.toString()).toBe("1");
    } finally {
      process.env.PQR_BIN = saved;
    }
  });
});
