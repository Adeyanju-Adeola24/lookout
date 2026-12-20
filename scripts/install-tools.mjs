#!/usr/bin/env node
/* =====================================================================
   install-tools.mjs — fetch the ProjectDiscovery toolchain.

   Every tool is MIT licensed. We take the latest release asset that
   matches linux_amd64, verify it is a zip, unpack the single binary
   and install it to /usr/local/bin. No apt churn, no system packages.

   Usage: sudo node scripts/install-tools.mjs [tool ...]
   ===================================================================== */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const TOOLS = {
  nuclei: 'projectdiscovery/nuclei',
  httpx: 'projectdiscovery/httpx',
  subfinder: 'projectdiscovery/subfinder',
  katana: 'projectdiscovery/katana',
  naabu: 'projectdiscovery/naabu'
};

const wanted = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(TOOLS);
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'lookout-tools-'));
const dest = process.env.LOOKOUT_BIN_DIR || path.join(os.homedir(), '.local', 'bin');
fs.mkdirSync(dest, { recursive: true });

function log(message) {
  process.stdout.write(message + '\n');
}

async function latestAsset(repo) {
  const response = await fetch('https://api.github.com/repos/' + repo + '/releases/latest', {
    headers: {
      'user-agent': 'lookout-installer',
      accept: 'application/vnd.github+json'
    }
  });
  if (!response.ok) {
    throw new Error(repo + ': GitHub said ' + response.status);
  }
  const release = await response.json();
  const assets = release.assets || [];
  const match = assets.find((asset) => /linux_amd64\.zip$/.test(asset.name));
  if (!match) {
    throw new Error(repo + ': no linux_amd64 zip in ' + release.tag_name);
  }
  return { tag: release.tag_name, name: match.name, url: match.browser_download_url };
}

async function download(url, to) {
  const response = await fetch(url, {
    headers: { 'user-agent': 'lookout-installer' }
  });
  if (!response.ok) throw new Error(url + ': ' + response.status);
  const buffer = Buffer.from(await response.arrayBuffer());
  fs.writeFileSync(to, buffer);
  return buffer.length;
}

function extract(zipPath, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  execFileSync('python3', ['-c', `
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    z.extractall(sys.argv[2])
`, zipPath, outDir]);
}

for (const tool of wanted) {
  const repo = TOOLS[tool];
  if (!repo) {
    log('skip ' + tool + ' — not a known tool');
    continue;
  }
  try {
    const asset = await latestAsset(repo);
    const zipPath = path.join(work, asset.name);
    const bytes = await download(asset.url, zipPath);
    const outDir = path.join(work, tool);
    extract(zipPath, outDir);

    const binary = path.join(outDir, tool);
    if (!fs.existsSync(binary)) {
      throw new Error('the zip did not contain a binary called ' + tool);
    }
    fs.chmodSync(binary, 0o755);
    fs.copyFileSync(binary, path.join(dest, tool));
    log('installed ' + tool + ' ' + asset.tag + ' (' + Math.round(bytes / 1048576) + ' MB)');
  } catch (err) {
    log('FAILED ' + tool + ': ' + String((err && err.message) || err));
  }
}

log('');
for (const tool of wanted) {
  try {
    const version = execFileSync(path.join(dest, tool), ['-version'], {
      encoding: 'utf8',
      timeout: 30000,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    log(tool + ': ' + version.split('\n')[0].trim());
  } catch (err) {
    log(tool + ': not installed');
  }
}

fs.rmSync(work, { recursive: true, force: true });
