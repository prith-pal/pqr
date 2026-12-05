#!/usr/bin/env node
// Runs the pqr binary with the same arguments, stdio, and exit code.
import { spawn } from "node:child_process";
import { resolveBinary } from "../resolve.ts";

const run = async (): Promise<number> => {
  try {
    const bin = await resolveBinary();
    return await new Promise<number>((resolve, reject) => {
      const proc = spawn(bin, process.argv.slice(2), { stdio: "inherit", env: { ...process.env, PQR_SHIM: "1" } });
      proc.on("error", reject);
      proc.on("close", (code, signal) => resolve(code ?? (signal ? 1 : 0)));
    });
  } catch (error) {
    console.error(`pqr: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
};

process.exit(await run());
