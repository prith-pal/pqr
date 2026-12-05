import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  binaryName,
  cargoHint,
  installFromRelease,
  resolveBinary,
  sha256Hex,
  targetFor,
  verifySha256,
  version,
} from "../resolve.ts";

describe("targetFor", () => {
  test("maps the four supported platforms", () => {
    expect(targetFor("darwin", "arm64")).toBe("darwin-arm64");
    expect(targetFor("darwin", "x64")).toBe("darwin-x64");
    expect(targetFor("linux", "x64")).toBe("linux-x64");
    expect(targetFor("linux", "arm64")).toBe("linux-arm64");
  });

  test("maps Windows x64 to the windows-x64 release asset", () => {
    expect(targetFor("win32", "x64")).toBe("windows-x64");
  });

  test("returns undefined for anything else", () => {
    expect(targetFor("win32", "arm64")).toBeUndefined();
    expect(targetFor("linux", "riscv64")).toBeUndefined();
  });
});

describe("cargoHint", () => {
  test("installs with --locked", () => {
    expect(cargoHint).toContain("cargo install --locked");
  });
});

describe("binaryName", () => {
  test("is pqr.exe on Windows and pqr elsewhere", () => {
    expect(binaryName("win32")).toBe("pqr.exe");
    expect(binaryName("darwin")).toBe("pqr");
    expect(binaryName("linux")).toBe("pqr");
  });
});

describe("sha256", () => {
  const bytes = new TextEncoder().encode("abc");
  const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

  test("hashes known input", () => {
    expect(sha256Hex(bytes)).toBe(abc);
  });

  test("accepts a bare hash and the sha256sum format", () => {
    expect(() => verifySha256(bytes, abc)).not.toThrow();
    expect(() => verifySha256(bytes, `${abc.toUpperCase()}  pqr-linux-x64.tar.gz\n`)).not.toThrow();
  });

  test("refuses a mismatch", () => {
    expect(() => verifySha256(bytes, "0".repeat(64))).toThrow("checksum mismatch");
    expect(() => verifySha256(bytes, "")).toThrow("checksum mismatch");
  });
});

const tarball = (dir: string, entries: string[]): Uint8Array => {
  const archive = join(dir, "test.tar.gz");
  const result = spawnSync("tar", ["-czf", archive, "-C", dir, ...entries], { encoding: "utf8" });
  if (result.status !== 0) throw new Error(result.stderr);
  return new Uint8Array(readFileSync(archive));
};

// Serves `bytes` as the release asset, with a matching checksum file.
const releaseFetcher = (bytes: Uint8Array) => async (url: string): Promise<Response> =>
  url.endsWith(".sha256")
    ? new Response(`${sha256Hex(bytes)}  pqr.tar.gz\n`)
    : new Response(bytes);

describe("installFromRelease", () => {
  test.skipIf(process.platform === "win32")("unpacks only the pqr binary", async () => {
    const work = mkdtempSync(join(tmpdir(), "pqr-resolve-"));
    writeFileSync(join(work, "pqr"), "#!/bin/sh\n");
    writeFileSync(join(work, "README.md"), "must not be unpacked");
    const bytes = tarball(work, ["pqr", "README.md"]);
    const dest = join(work, "dest");
    const binary = await installFromRelease("linux-x64", dest, releaseFetcher(bytes));
    expect(binary).toBe(join(dest, "pqr"));
    expect(existsSync(join(dest, "README.md"))).toBe(false);
    expect(statSync(binary).mode & 0o777).toBe(0o755);
  });

  test.skipIf(process.platform === "win32")("refuses a tarball whose pqr is a symlink", async () => {
    const work = mkdtempSync(join(tmpdir(), "pqr-resolve-"));
    const target = join(work, "outside.txt");
    writeFileSync(target, "not the binary");
    chmodSync(target, 0o600);
    symlinkSync(target, join(work, "pqr"));
    const bytes = tarball(work, ["pqr"]);
    await expect(
      installFromRelease("linux-x64", join(work, "dest"), releaseFetcher(bytes)),
    ).rejects.toThrow("pqr binary");
    expect(statSync(target).mode & 0o777).toBe(0o600);
  });

  test("refuses a tarball whose checksum does not match, without touching the network", async () => {
    const dest = mkdtempSync(join(tmpdir(), "pqr-resolve-"));
    const fake = async (url: string): Promise<Response> =>
      new Response(url.endsWith(".sha256") ? "0".repeat(64) : "not really a tarball");
    await expect(installFromRelease("linux-x64", dest, fake)).rejects.toThrow("checksum mismatch");
    expect(await Bun.file(join(dest, "pqr")).exists()).toBe(false);
  });

  test("reports an HTTP failure", async () => {
    const dest = mkdtempSync(join(tmpdir(), "pqr-resolve-"));
    const fake = async (): Promise<Response> => new Response("nope", { status: 404 });
    await expect(installFromRelease("linux-x64", dest, fake)).rejects.toThrow("404");
  });
});

describe("resolveBinary", () => {
  const saved = { ...process.env };
  afterEach(() => {
    process.env = { ...saved };
  });

  test("PQR_BIN wins", async () => {
    process.env.PQR_BIN = "/some/where/pqr";
    expect(await resolveBinary()).toBe("/some/where/pqr");
  });

  test("a pqr on PATH is used, but never the shim itself", async () => {
    delete process.env.PQR_BIN;
    const real = mkdtempSync(join(tmpdir(), "pqr-path-real-"));
    const shimDir = mkdtempSync(join(tmpdir(), "pqr-path-shim-"));
    writeFileSync(join(real, "pqr"), "\x7fELF fake binary", { mode: 0o755 });
    const script = join(shimDir, "pqr");
    writeFileSync(script, "#!/usr/bin/env bun\n", { mode: 0o755 });
    process.env.PATH = `${shimDir}:${real}`;
    expect(await resolveBinary({ self: [script] })).toBe(join(real, "pqr"));
  });

  test("a script on PATH (pnpm or yarn wrapper) is never taken for the binary", async () => {
    delete process.env.PQR_BIN;
    delete process.env.PQR_SHIM;
    const wrapper = mkdtempSync(join(tmpdir(), "pqr-path-wrap-"));
    writeFileSync(join(wrapper, "pqr"), "#!/bin/sh\nexec node shim.js\n", { mode: 0o755 });
    const cache = mkdtempSync(join(tmpdir(), "pqr-cache-"));
    process.env.XDG_CACHE_HOME = cache;
    process.env.PATH = wrapper;
    const dir = join(cache, "pqr", version);
    await Bun.write(join(dir, "pqr"), "cached");
    expect(await resolveBinary({ self: [] })).toBe(join(dir, "pqr"));
  });

  test("PQR_SHIM skips the PATH scan entirely", async () => {
    delete process.env.PQR_BIN;
    process.env.PQR_SHIM = "1";
    const real = mkdtempSync(join(tmpdir(), "pqr-path-real-"));
    writeFileSync(join(real, "pqr"), "\x7fELF fake binary", { mode: 0o755 });
    const cache = mkdtempSync(join(tmpdir(), "pqr-cache-"));
    process.env.XDG_CACHE_HOME = cache;
    process.env.PATH = real;
    const dir = join(cache, "pqr", version);
    await Bun.write(join(dir, "pqr"), "cached");
    expect(await resolveBinary({ self: [] })).toBe(join(dir, "pqr"));
  });

  test("a cached download is used before any download", async () => {
    delete process.env.PQR_BIN;
    const cache = mkdtempSync(join(tmpdir(), "pqr-cache-"));
    process.env.XDG_CACHE_HOME = cache;
    process.env.PATH = "";
    const dir = join(cache, "pqr", version);
    await Bun.write(join(dir, "pqr"), "#!/bin/sh\n");
    const never = async (): Promise<Response> => {
      throw new Error("network used");
    };
    expect(await resolveBinary({ fetcher: never })).toBe(join(dir, "pqr"));
  });

  test("a failed download gives the cargo hint", async () => {
    delete process.env.PQR_BIN;
    process.env.XDG_CACHE_HOME = mkdtempSync(join(tmpdir(), "pqr-cache-"));
    process.env.PATH = "";
    const down = async (): Promise<Response> => new Response("", { status: 404 });
    await expect(resolveBinary({ fetcher: down })).rejects.toThrow("cargo install");
  });

  test("a failed unpack leaves no scratch folder behind", async () => {
    delete process.env.PQR_BIN;
    const cache = mkdtempSync(join(tmpdir(), "pqr-cache-"));
    process.env.XDG_CACHE_HOME = cache;
    process.env.PATH = "";
    const bytes = new TextEncoder().encode("not a tarball");
    await expect(resolveBinary({ fetcher: releaseFetcher(bytes) })).rejects.toThrow("cargo install");
    const root = join(cache, "pqr");
    const leftovers = existsSync(root)
      ? readdirSync(root, { recursive: true }).map(String).filter((name) => name.includes(".partial-"))
      : [];
    expect(leftovers).toEqual([]);
  });
});
