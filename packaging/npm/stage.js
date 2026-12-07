#!/usr/bin/env node
// Assemble publishable npm packages from release binaries. No dependencies.
//
//   node packaging/npm/stage.js --version 1.2.3 --artifacts <dir> --out <dir> [--allow-missing]
//
// <artifacts>/<rust-target>/pkgw[.exe] must exist for every entry in platforms.json.
// Output: <out>/pkgwatch (launcher) and <out>/<platform-dir> per binary package.
"use strict";

const fs = require("node:fs");
const path = require("node:path");

function arg(name, required = true) {
  const i = process.argv.indexOf(`--${name}`);
  if (i === -1 || i + 1 >= process.argv.length) {
    if (required) fail(`missing --${name}`);
    return undefined;
  }
  return process.argv[i + 1];
}
function fail(msg) {
  process.stderr.write(`stage: ${msg}\n`);
  process.exit(1);
}

const here = __dirname;
const root = path.resolve(here, "..", "..");
const version = arg("version");
const artifacts = path.resolve(arg("artifacts"));
const out = path.resolve(arg("out"));
const allowMissing = process.argv.includes("--allow-missing");

if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) fail(`not a semver version: ${version}`);

const platforms = JSON.parse(fs.readFileSync(path.join(here, "platforms.json"), "utf8"));
const tmpl = fs.readFileSync(path.join(here, "platform", "package.json.tmpl"), "utf8");
const licenses = ["LICENSE-MIT", "LICENSE-APACHE"];

function assertNoScripts(pkgJson, where) {
  // Install-time code execution is exactly what this tool warns users about.
  if (pkgJson.scripts && Object.keys(pkgJson.scripts).length > 0) fail(`${where}: "scripts" is forbidden`);
}

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

const staged = [];
for (const p of platforms) {
  const bin = path.join(artifacts, p.target, p.exe);
  if (!fs.existsSync(bin)) {
    if (allowMissing) {
      process.stderr.write(`stage: skipping ${p.pkg} (no ${bin})\n`);
      continue;
    }
    fail(`missing binary ${bin}`);
  }
  const dir = path.join(out, p.pkg.replace("@pshah-lab/", ""));
  fs.mkdirSync(path.join(dir, "bin"), { recursive: true });
  const json = tmpl.replace(/\{\{(\w+)\}\}/g, (_, k) => {
    const v = k === "version" ? version : p[k];
    if (v === undefined) fail(`template key ${k} unknown`);
    return v;
  });
  const parsed = JSON.parse(json);
  assertNoScripts(parsed, p.pkg);
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify(parsed, null, 2) + "\n");
  fs.copyFileSync(bin, path.join(dir, "bin", p.exe));
  fs.chmodSync(path.join(dir, "bin", p.exe), 0o755);
  for (const l of licenses) fs.copyFileSync(path.join(root, l), path.join(dir, l));
  staged.push(p.pkg);
}

const launcherSrc = path.join(here, "pkgwatch");
const launcher = path.join(out, "pkgwatch");
fs.mkdirSync(path.join(launcher, "bin"), { recursive: true });
const pkg = JSON.parse(fs.readFileSync(path.join(launcherSrc, "package.json"), "utf8"));
assertNoScripts(pkg, "pkgwatch");
pkg.version = version;
for (const dep of Object.keys(pkg.optionalDependencies)) {
  if (!platforms.some((p) => p.pkg === dep)) fail(`optionalDependency ${dep} is not in platforms.json`);
  pkg.optionalDependencies[dep] = version;
}
for (const p of platforms) {
  if (!(p.pkg in pkg.optionalDependencies)) fail(`${p.pkg} is missing from optionalDependencies`);
}
fs.writeFileSync(path.join(launcher, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
fs.copyFileSync(path.join(launcherSrc, "bin", "pkgw.js"), path.join(launcher, "bin", "pkgw.js"));
fs.chmodSync(path.join(launcher, "bin", "pkgw.js"), 0o755);
for (const f of [...licenses, "README.md"]) fs.copyFileSync(path.join(root, f), path.join(launcher, f));

process.stdout.write(JSON.stringify({ version, launcher: "pkgwatch", platforms: staged }) + "\n");
