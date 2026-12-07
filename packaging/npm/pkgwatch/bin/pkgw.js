#!/usr/bin/env node
// Thin launcher: finds the prebuilt binary that npm installed as a platform-specific
// optionalDependency and runs it. No install scripts, no downloads, no network.
"use strict";

const { spawnSync } = require("node:child_process");
const path = require("node:path");

const PLATFORMS = {
  "linux-x64": "@pshah-lab/pkgwatch-linux-x64",
  "linux-arm64": "@pshah-lab/pkgwatch-linux-arm64",
  "darwin-x64": "@pshah-lab/pkgwatch-darwin-x64",
  "darwin-arm64": "@pshah-lab/pkgwatch-darwin-arm64",
  "win32-x64": "@pshah-lab/pkgwatch-win32-x64",
  "win32-arm64": "@pshah-lab/pkgwatch-win32-arm64",
};

function binaryPath() {
  const key = `${process.platform}-${process.arch}`;
  const pkg = PLATFORMS[key];
  if (!pkg) {
    throw new Error(`pkgwatch: no prebuilt binary for ${key}. Build it from source (see the README)`);
  }
  let manifest;
  try {
    manifest = require.resolve(`${pkg}/package.json`);
  } catch {
    throw new Error(
      `pkgwatch: the platform package ${pkg} is not installed.\n` +
        "It is an optionalDependency; reinstall without --omit=optional / --no-optional.",
    );
  }
  return path.join(path.dirname(manifest), "bin", process.platform === "win32" ? "pkgw.exe" : "pkgw");
}

let exe;
try {
  exe = binaryPath();
} catch (e) {
  process.stderr.write(`${e.message}\n`);
  process.exit(2);
}

// No shell: arguments are passed through verbatim.
const r = spawnSync(exe, process.argv.slice(2), { stdio: "inherit", shell: false, windowsHide: true });
if (r.error) {
  process.stderr.write(`pkgwatch: failed to start ${exe}: ${r.error.message}\n`);
  process.exit(2);
}
if (r.signal) {
  process.kill(process.pid, r.signal);
}
process.exit(r.status ?? 2);
