// Finds the pqr binary: $PQR_BIN, a pqr on PATH, a cached download, or a GitHub Releases download.
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { chmod, lstat, mkdir, open, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pkg from "./package.json" with { type: "json" };

type Fetcher = (url: string) => Promise<Response>;

type ResolveOptions = {
  // Scripts to skip when scanning PATH, so the shim never runs itself.
  self?: string[];
  fetcher?: Fetcher;
};

const REPO = "prith-pal/pqr";

const TARGETS: Record<string, string> = {
  "darwin-arm64": "darwin-arm64",
  "darwin-x64": "darwin-x64",
  "linux-x64": "linux-x64",
  "linux-arm64": "linux-arm64",
  "win32-x64": "windows-x64",
};

export const version: string = pkg.version;

export const cargoHint =
  "Install it with Rust instead: cargo install --locked --git https://github.com/prith-pal/pqr";

export const targetFor = (platform: string, arch: string): string | undefined =>
  TARGETS[`${platform}-${arch}`];

export const binaryName = (platform: string = process.platform): string =>
  platform === "win32" ? "pqr.exe" : "pqr";

export const cacheDir = (): string =>
  join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "pqr", version);

export const sha256Hex = (bytes: Uint8Array): string =>
  createHash("sha256").update(bytes).digest("hex");

// Accepts "<hex>" or "<hex>  <filename>" (the sha256sum format).
export const verifySha256 = (bytes: Uint8Array, checksumText: string): void => {
  const expected = checksumText.trim().split(/\s+/)[0]?.toLowerCase() ?? "";
  const actual = sha256Hex(bytes);
  if (expected !== actual) {
    throw new Error(`checksum mismatch: expected ${expected || "(empty)"}, got ${actual}`);
  }
};

const isExecutableFile = async (path: string): Promise<boolean> => {
  try {
    const info = await stat(path);
    return info.isFile() && info.size > 0;
  } catch {
    return false;
  }
};

const sameFile = async (a: string, b: string): Promise<boolean> => {
  try {
    return (await realpath(a)) === (await realpath(b));
  } catch {
    return false;
  }
};

const anySame = async (candidate: string, selves: string[]): Promise<boolean> => {
  for (const self of selves) if (await sameFile(candidate, self)) return true;
  return false;
};

// The real pqr is a compiled binary. A script (pnpm or yarn wrapper) starts with "#!".
const isScript = async (path: string): Promise<boolean> => {
  try {
    const handle = await open(path, "r");
    try {
      const head = Buffer.alloc(2);
      await handle.read(head, 0, 2, 0);
      return head[0] === 0x23 && head[1] === 0x21;
    } finally {
      await handle.close();
    }
  } catch {
    return false;
  }
};

// PQR_SHIM is set by the shim when it spawns the binary, so a nested shim never scans PATH.
const findOnPath = async (selves: string[]): Promise<string | undefined> => {
  if (process.env.PQR_SHIM) return undefined;
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, binaryName());
    if (!(await isExecutableFile(candidate))) continue;
    if (await anySame(candidate, selves)) continue;
    if (await isScript(candidate)) continue;
    return candidate;
  }
  return undefined;
};

const download = async (fetcher: Fetcher, url: string): Promise<Response> => {
  const res = await fetcher(url);
  if (!res.ok) throw new Error(`download failed (${res.status}) for ${url}`);
  return res;
};

// Windows 10+ ships bsdtar in System32; use it so a GNU tar on PATH (Git for Windows) can't misread drive-letter paths.
const tarCommand = (): string =>
  process.platform === "win32" ? join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe") : "tar";

const untar = (archive: string, destDir: string, member: string): Promise<void> =>
  new Promise((resolve, reject) => {
    const proc = spawn(tarCommand(), ["-xzf", archive, "-C", destDir, member], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    proc.stderr.on("data", (chunk) => (stderr += chunk));
    proc.on("error", reject);
    proc.on("close", (code) =>
      code === 0 ? resolve() : reject(new Error(`tar failed: ${stderr.trim()}`)),
    );
  });

// Downloads the release asset, checks its SHA-256, and unpacks the pqr binary into `destDir`.
export const installFromRelease = async (
  target: string,
  destDir: string,
  fetcher: Fetcher = fetch,
): Promise<string> => {
  const base = `https://github.com/${REPO}/releases/download/v${version}/pqr-${target}.tar.gz`;
  const tarball = new Uint8Array(await (await download(fetcher, base)).arrayBuffer());
  verifySha256(tarball, await (await download(fetcher, `${base}.sha256`)).text());
  await mkdir(destDir, { recursive: true });
  const archive = join(destDir, `pqr-${target}.tar.gz`);
  await writeFile(archive, tarball);
  await untar(archive, destDir, binaryName());
  await rm(archive, { force: true });
  const binary = join(destDir, binaryName());
  // lstat does not follow a symlink, so a link in the archive can never be chmod'ed or run.
  const info = await lstat(binary).catch(() => undefined);
  if (!info?.isFile()) throw new Error("the archive did not contain a pqr binary");
  if (process.platform !== "win32") await chmod(binary, 0o755);
  return binary;
};

export const resolveBinary = async (options: ResolveOptions = {}): Promise<string> => {
  const fromEnv = process.env.PQR_BIN;
  if (fromEnv) return fromEnv;

  const here = dirname(fileURLToPath(import.meta.url));
  const selves = options.self ?? [
    join(here, "bin", "pqr.ts"),
    join(here, "bin", "pqr.js"),
    join(here, "pqr.js"),
    process.argv[1] ?? "",
  ];
  const onPath = await findOnPath(selves.filter(Boolean));
  if (onPath) return onPath;

  const cached = join(cacheDir(), binaryName());
  if (await isExecutableFile(cached)) return cached;

  const target = targetFor(process.platform, process.arch);
  if (!target) {
    throw new Error(`No prebuilt pqr for ${process.platform}-${process.arch}. ${cargoHint}`);
  }
  // Unpack into a scratch folder first so a failed download never leaves a half-written cache.
  // The name is unique per call, so two concurrent resolutions never share one.
  const scratch = `${cacheDir()}.partial-${randomUUID()}`;
  try {
    const built = await installFromRelease(target, scratch, options.fetcher);
    await mkdir(cacheDir(), { recursive: true });
    try {
      await rename(built, cached);
    } catch (error) {
      // Another process may have installed it first; rename cannot replace it on Windows.
      if (!(await isExecutableFile(cached))) throw error;
    }
    return cached;
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Could not get a pqr binary: ${reason}. ${cargoHint}`);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
};
