// Runs against the built dist/ with plain Node: node --test test-node/
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { before, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../../../target/debug/pqr");
const SHIM = resolve(here, "../dist/bin/pqr.js");
const tempDir = () => mkdtempSync(join(tmpdir(), "pqr-node-"));

before(() => {
  process.env.PQR_BIN = BIN;
});

test("keygen, encrypt, decryptText round trip", async () => {
  const { keygen, encrypt, decryptText } = await import("../dist/index.js");
  const dir = tempDir();
  assert.match(await keygen({ dir }), /^-----BEGIN PGP PUBLIC KEY BLOCK-----/);
  const message = await encrypt("Begun, the Clone War has.", { dir });
  assert.equal(await decryptText(message, { dir }), "Begun, the Clone War has.");
});

test("a message for another key throws a PqrError", async () => {
  const { keygen, encrypt, decrypt, PqrError } = await import("../dist/index.js");
  const dir = tempDir();
  await keygen({ dir });
  await keygen({ dir, identity: "other" });
  const message = await encrypt("not yours", { dir, identity: "other" });
  await assert.rejects(decrypt(message, { dir }), (error) => {
    assert.ok(error instanceof PqrError);
    assert.equal(error.reason, "not-for-this-key");
    return true;
  });
});

test("the bin shim passes args, stdin, and exit codes through", () => {
  const env = { ...process.env, PQR_BIN: BIN, PQR_DIR: tempDir() };
  const run = (args, input) =>
    spawnSync("node", [SHIM, ...args], { env, input, encoding: "utf8" });
  assert.equal(run(["keygen"]).status, 0);
  const enc = run(["-e"], "through the shim");
  assert.equal(enc.status, 0);
  assert.equal(run(["-d"], enc.stdout).stdout, "through the shim");
  const bad = run(["-d", "no-such-file.pgp"]);
  assert.equal(bad.status, 1);
});
