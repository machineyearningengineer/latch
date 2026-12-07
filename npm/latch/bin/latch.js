#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const { execFileSync, spawnSync } = require("node:child_process");
const path = require("node:path");
const { BIN_PATH } = require("../install.js");

if (!fs.existsSync(BIN_PATH)) {
  execFileSync(process.execPath, [path.join(__dirname, "..", "install.js")], {
    stdio: "inherit",
  });
}

const result = spawnSync(BIN_PATH, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`[latch] failed to execute binary: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
