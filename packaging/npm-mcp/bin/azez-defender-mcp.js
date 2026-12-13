#!/usr/bin/env node
"use strict";

const { spawn, spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");

const pkg = require("../package.json");
const VERSION = pkg.version;
const REPO = "blueto100/AzezDefender";
const ZIP_NAME = "AzezDefender-x86_64-pc-windows-msvc.zip";

function fail(msg) {
  process.stderr.write(`[azez-defender-mcp] ERROR: ${msg}\n`);
  process.exit(1);
}

if (process.platform !== "win32") {
  fail("AzezDefender requires Windows 10/11 (native Win32 AppContainer isolation).");
}

function getInstallBinDir() {
  const localAppData =
    process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  return path.join(localAppData, "AzezDefender", "bin");
}

function findExistingAzz() {
  const installed = path.join(getInstallBinDir(), "azz.exe");
  if (fs.existsSync(installed)) {
    return installed;
  }
  const whereRes = spawnSync("where.exe", ["azz.exe"], { encoding: "utf8" });
  if (whereRes.status === 0 && whereRes.stdout) {
    const first = whereRes.stdout
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find(Boolean);
    if (first && fs.existsSync(first)) {
      return first;
    }
  }
  return null;
}

function downloadBuffer(url, redirects = 5) {
  return new Promise((resolve, reject) => {
    if (redirects <= 0) {
      return reject(new Error(`Too many redirects fetching ${url}`));
    }
    const req = https.get(
      url,
      { headers: { "User-Agent": `azez-defender-mcp/${VERSION}` } },
      (res) => {
        if (
          res.statusCode >= 300 &&
          res.statusCode < 400 &&
          res.headers.location
        ) {
          res.resume();
          return resolve(downloadBuffer(res.headers.location, redirects - 1));
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks)));
      }
    );
    req.on("error", reject);
  });
}

async function ensureAzzBinary() {
  const existing = findExistingAzz();
  if (existing) {
    return existing;
  }

  const binDir = getInstallBinDir();
  fs.mkdirSync(binDir, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "azez-mcp-"));
  const zipPath = path.join(tmpDir, ZIP_NAME);

  const baseUrls = [
    `https://github.com/${REPO}/releases/download/v${VERSION}`,
    `https://github.com/${REPO}/releases/latest/download`,
  ];

  let zipBuf = null;
  let sumsText = null;
  let lastErr = null;

  for (const base of baseUrls) {
    try {
      process.stderr.write(
        `[azez-defender-mcp] Downloading AzezDefender from ${base}...\n`
      );
      zipBuf = await downloadBuffer(`${base}/${ZIP_NAME}`);
      sumsText = (await downloadBuffer(`${base}/SHA256SUMS.txt`)).toString("utf8");
      break;
    } catch (err) {
      lastErr = err;
    }
  }

  if (!zipBuf || !sumsText) {
    fail(
      `Failed to download AzezDefender release bundle (${lastErr?.message || "unknown error"}). Install manually with: winget install azez`
    );
  }

  const expectedLine = sumsText
    .split(/\r?\n/)
    .find((line) => line.includes(ZIP_NAME));
  if (!expectedLine) {
    fail(`SHA256SUMS.txt does not contain an entry for ${ZIP_NAME}`);
  }
  const expectedHash = expectedLine.trim().split(/\s+/)[0].toLowerCase();
  const actualHash = crypto.createHash("sha256").update(zipBuf).digest("hex");
  if (actualHash !== expectedHash) {
    fail(
      `SHA-256 verification failed for ${ZIP_NAME} (expected ${expectedHash}, got ${actualHash})`
    );
  }

  fs.writeFileSync(zipPath, zipBuf);
  const expand = spawnSync(
    "powershell.exe",
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      `Expand-Archive -Path '${zipPath.replace(/'/g, "''")}' -DestinationPath '${binDir.replace(/'/g, "''")}' -Force`,
    ],
    { stdio: ["ignore", "ignore", "pipe"], encoding: "utf8" }
  );
  fs.rmSync(tmpDir, { recursive: true, force: true });

  if (expand.status !== 0) {
    fail(`Failed to extract ${ZIP_NAME}: ${expand.stderr || "Expand-Archive error"}`);
  }

  const azzExe = path.join(binDir, "azz.exe");
  if (!fs.existsSync(azzExe)) {
    fail(`azz.exe not found after extracting into ${binDir}`);
  }
  return azzExe;
}

(async () => {
  const azzExe = await ensureAzzBinary();
  const child = spawn(azzExe, ["mcp"], {
    stdio: "inherit",
    windowsHide: true,
  });
  child.on("error", (err) => fail(`Failed to spawn ${azzExe}: ${err.message}`));
  child.on("exit", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
    } else {
      process.exit(code ?? 0);
    }
  });
})();
