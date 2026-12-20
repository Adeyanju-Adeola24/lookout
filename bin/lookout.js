#!/usr/bin/env node
/* =====================================================================
   bin/lookout.js — the lookout CLI entry point.

   Commands:
     lookout scan [--target <name>]   run one scan now
     lookout findings [--state open|resolved] [--target <name>]
     lookout assets [--target <name>]
     lookout serve [--port <n>]       start the HTTP API
     lookout --help

   Exit codes: 0 clean, 1 new findings, 2 usage or config error.
   ===================================================================== */
import { listen } from '../src/app.js';
import { validateConfig, defaultConfigPath } from '../src/targets.js';
import fs from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const configPath = process.env.LOOKOUT_CONFIG || defaultConfigPath();

function usage() {
  process.stdout.write(
`lookout — continuous exposure monitor for authorised targets.

Usage: lookout <command> [options]

Commands:
  scan        Run one scan now (optionally --target <name>).
  findings    List open/resolved findings (--state, --target).
  assets      List discovered assets (--target).
  serve       Start the HTTP API (--port, default 4123).
  --help      Show this help.

Exit codes: 0 clean, 1 new findings, 2 usage or config error.

Config: $LOOKOUT_CONFIG or ~/.config/lookout/lookout.json
`);
  process.exit(0);
}

function fail(code, message) {
  process.stderr.write('lookout: ' + message + '\n');
  process.exit(code);
}

function loadConfig() {
  let raw;
  try { raw = fs.readFileSync(configPath, 'utf8'); }
  catch (err) { fail(2, 'could not read config ' + configPath + ': ' + String(err.message || err)); }
  let parsed;
  try { parsed = JSON.parse(raw); }
  catch (err) { fail(2, 'config is not valid JSON: ' + String(err.message || err)); }
  const checked = validateConfig(parsed);
  if (!checked.ok) fail(2, 'config invalid: ' + checked.errors.join('; '));
  return checked.targets;
}

function findTarget(targets, name) {
  const t = targets.find((x) => x.name === name);
  if (!t) fail(2, 'no authorised target named "' + name + '"');
  return t;
}

async function main() {
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') usage();

  if (cmd === 'scan') {
    let targetName = '';
    for (let i = 1; i < argv.length; i++) {
      if (argv[i] === '--target' && argv[i + 1]) { targetName = argv[i + 1]; i++; }
    }
    const targets = loadConfig();
    const chosen = targetName ? [findTarget(targets, targetName)] : targets;
    if (!chosen.length) fail(2, 'no targets to scan');

    const { scanTarget } = await import('../src/app.js');
    const runId = 'cli_' + Date.now().toString(36);
    let newCount = 0;
    for (const target of chosen) {
      // re-open previous findings for the diff
      const { store } = await import('../src/app.js');
      const previous = store.openFindings(target.name);
      const result = await scanTarget(target, runId);
      const currentIds = new Set((result.findings || []).map((f) => f.id));
      const toResolve = [];
      for (const [id] of previous) if (!currentIds.has(id)) toResolve.push(id);
      store.resolveMissing(toResolve);
      newCount += result.findings ? result.findings.length : 0;
    }
    process.stdout.write('scan complete: ' + newCount + ' new finding' + (newCount === 1 ? '' : 's') + '\n');
    process.exit(newCount > 0 ? 1 : 0);
  }

  if (cmd === 'serve') {
    let port = 4123;
    for (let i = 1; i < argv.length; i++) {
      if (argv[i] === '--port' && argv[i + 1]) { port = Number(argv[i + 1]); i++; }
    }
    const targets = loadConfig();
    const host = process.env.HOST || '127.0.0.1';
    await listen(port, host);
    process.stdout.write('lookout API listening on ' + host + ':' + port + ' (' + targets.length + ' target' + (targets.length === 1 ? '' : 's') + ')\n');
    return;
  }

  if (cmd === 'findings' || cmd === 'assets') {
    const { store } = await import('../src/app.js');
    let state = 'open';
    let targetName = '';
    for (let i = 1; i < argv.length; i++) {
      if (argv[i] === '--state' && argv[i + 1]) { state = argv[i + 1]; i++; }
      else if (argv[i] === '--target' && argv[i + 1]) { targetName = argv[i + 1]; i++; }
    }
    const filters = {};
    if (targetName) filters.target = targetName;
    if (cmd === 'findings') {
      filters.status = state === 'resolved' ? 'resolved' : 'open';
      const rows = store.listFindings(filters);
      process.stdout.write(rows.length + ' finding' + (rows.length === 1 ? '' : 's') + ' (' + state + ')\n');
      for (const r of rows) {
        process.stdout.write('  [' + r.severity + '] ' + r.check + ' — ' + r.title + ' (' + r.host + ')' + (r.url ? ' ' + r.url : '') + '\n');
      }
    } else {
      const rows = store.listAssets(filters);
      process.stdout.write(rows.length + ' asset' + (rows.length === 1 ? '' : 's') + '\n');
      for (const r of rows) {
        process.stdout.write('  ' + r.host + ' ' + r.url + ' HTTP ' + r.status + ' (' + r.source + ')\n');
      }
    }
    return;
  }

  fail(2, 'unknown command: ' + cmd + ' (run `lookout --help`)');
}

main().catch((err) => {
  process.stderr.write('lookout: ' + String(err.message || err) + '\n');
  process.exit(2);
});
