#!/usr/bin/env node
// Thin launcher for npm-installed environments: delegates to the compiled Rust binary.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(import.meta.url);
const root = path.resolve(path.dirname(here), "..");
const binName = process.platform === "win32" ? "redact.exe" : "redact";

const candidates = [
  process.env.REDACT_BIN,
  path.join(root, "bin", "native", binName),
  path.join(root, "target", "release", binName),
  path.join(root, "target", "debug", binName),
  path.join(os.homedir(), ".local", "bin", binName),
  path.join(os.homedir(), ".cargo", "bin", binName),
].filter(Boolean);

const nativeBin = candidates.find((p) => {
  try {
    fs.accessSync(p, fs.constants.X_OK);
    return fs.statSync(p).isFile() && path.resolve(p) !== path.resolve(here);
  } catch {
    return false;
  }
});

if (!nativeBin) {
  process.stderr.write(
    "error: native `redact` binary not found. Reinstall `@khanglvm/redact` or build with `cargo build --release`.\n",
  );
  process.exit(1);
}

const result = spawnSync(nativeBin, process.argv.slice(2), { stdio: "inherit" });
process.exit(result.status ?? (result.signal ? 1 : 0));
