#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const REPO = "machineyearningengineer/latch";
const PKG = require("./package.json");
const VENDOR_DIR = path.join(__dirname, "vendor");
const BIN_PATH = path.join(VENDOR_DIR, "latch");

function resolveTarget() {
  const key = `${process.platform}-${process.arch}`;
  const map = {
    "darwin-arm64": "aarch64-apple-darwin",
    "darwin-x64": "x86_64-apple-darwin",
    "linux-x64": "x86_64-unknown-linux-gnu",
    "linux-arm64": "aarch64-unknown-linux-gnu",
  };
  const target = map[key];
  if (!target) {
    throw new Error(
      `Unsupported platform ${key}. Build from source: cargo install latch-cli`
    );
  }
  return target;
}

async function fetchBuffer(url) {
  const res = await fetch(url, {
    headers: { "User-Agent": `latch-npm/${PKG.version}` },
    redirect: "follow",
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

function parseChecksum(sumsText, archiveName) {
  for (const line of sumsText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2) {
      const file = parts[1].replace(/^\*/, "");
      if (file === archiveName) return parts[0].toLowerCase();
    }
  }
  throw new Error(`Checksum missing for ${archiveName} in SHA256SUMS.txt`);
}

async function install() {
  if (process.env.LATCH_SKIP_DOWNLOAD === "1") return;

  const target = resolveTarget();
  const version = `v${PKG.version}`;
  const archive = `latch-${target}.tar.gz`;
  const baseUrl = `https://github.com/${REPO}/releases/download/${version}`;

  const [archiveBuf, sumsBuf] = await Promise.all([
    fetchBuffer(`${baseUrl}/${archive}`),
    fetchBuffer(`${baseUrl}/SHA256SUMS.txt`),
  ]);

  const expected = parseChecksum(sumsBuf.toString("utf8"), archive);
  const actual = crypto.createHash("sha256").update(archiveBuf).digest("hex");
  if (actual !== expected) {
    throw new Error(
      `SHA-256 mismatch for ${archive}: expected ${expected}, got ${actual}`
    );
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "latch-npm-"));
  try {
    const tgzPath = path.join(tmpDir, archive);
    fs.writeFileSync(tgzPath, archiveBuf);
    execFileSync("tar", ["-xzf", tgzPath, "-C", tmpDir], { stdio: "pipe" });
    fs.mkdirSync(VENDOR_DIR, { recursive: true });
    fs.copyFileSync(path.join(tmpDir, "latch"), BIN_PATH);
    fs.chmodSync(BIN_PATH, 0o755);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

if (require.main === module) {
  install().catch((err) => {
    console.error(`[latch] install failed: ${err.message}`);
    process.exit(1);
  });
}

module.exports = { BIN_PATH, install };
