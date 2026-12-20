/* =====================================================================
   app.js — the lookout HTTP API (node:http, no dependencies).

   Endpoints:
     GET  /health
     GET  /assets
     GET  /scans
     GET  /findings?state=open|new|resolved
     POST /scans        run one scan now (body: { target: "name" } or JSON)
     GET  /api-surface  discovered endpoints + open ports

   Errors are always { "error": { "code": "...", "message": "..." } }
   with the right status code (400 / 404 / 409 / 500).
   ===================================================================== */
import http from 'node:http';
import { LookoutStore } from './db.js';
import { validateConfig, assertAuthorized, hostsFor, urlsFor, urlAllowed, defaultConfigPath } from './targets.js';
import { withFingerprints, fingerprint, diffFindings } from './fingerprint.js';
import { checkUrl } from './checks.js';
import { subfinderScan, httpxScan, nucleiScan, isInstalled } from './scanners.js';
import { alertOnDiff, notifyConfig } from './notify.js';

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const DB_FILE = process.env.LOOKOUT_DB || path.join(os.homedir(), '.local', 'state', 'lookout', 'lookout.db');
const CONFIG_FILE = defaultConfigPath();

const store = new LookoutStore(DB_FILE);
let config = null;
let configError = null;
try {
  const raw = fs.readFileSync(CONFIG_FILE, 'utf8');
  const parsed = JSON.parse(raw);
  const checked = validateConfig(parsed);
  config = checked;
  if (!checked.ok) configError = checked.errors.join('; ');
} catch (err) {
  configError = 'could not load config: ' + String(err.message || err);
}

let scanning = false;

function json(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'x-content-type-options': 'nosniff'
  });
  res.end(body);
}

function error(res, status, code, message) {
  json(res, status, { error: { code, message } });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** Run the full check set for one authorised target. Returns new findings. */
async function scanTarget(target, runId) {
  const result = { newAssets: 0, findings: [], tools: [] };

  const urls = urlsFor(target);
  const hosts = hostsFor(target);

  for (const targetUrl of urls) {
    if (!urlAllowed(targetUrl, hosts)) continue;
    try {
      const found = await checkUrl({ host: new URL(targetUrl).hostname, url: targetUrl });
      for (const finding of found) {
        const id = fingerprint(finding);
        const kind = store.upsertFinding({ ...finding, id, target: target.name }, runId);
        if (kind === 'new') result.findings.push({ ...finding, id });
        store.upsertAsset({
          target: target.name,
          host: new URL(targetUrl).hostname,
          url: targetUrl,
          source: 'checks'
        });
        result.newAssets += 1;
      }
    } catch (err) {
      /* individual URL failure is not a scan failure */
    }
  }

  const domain = hosts[0];
  if (domain && isInstalled('subfinder')) {
    const sub = subfinderScan(domain);
    result.tools.push({ tool: 'subfinder', ok: sub.ok, error: sub.error, count: sub.findings.length });
  } else {
    result.tools.push({ tool: 'subfinder', ok: false, error: domain ? 'not installed' : 'no domain', count: 0 });
  }

  const probeUrls = urls.slice(0, 20);
  if (probeUrls.length && isInstalled('httpx')) {
    const hp = httpxScan(probeUrls);
    result.tools.push({ tool: 'httpx', ok: hp.ok, error: hp.error, count: hp.findings.length });
  } else {
    result.tools.push({ tool: 'httpx', ok: false, error: 'not installed', count: 0 });
  }

  if (probeUrls.length && isInstalled('nuclei')) {
    const nu = nucleiScan(probeUrls);
    result.tools.push({ tool: 'nuclei', ok: nu.ok, error: nu.error, count: nu.findings.length });
  } else {
    result.tools.push({ tool: 'nuclei', ok: false, error: 'not installed', count: 0 });
  }

  return result;
}

const server = http.createServer(async (req, res) => {
  try {
    const parsed = new URL(req.url || '', 'http://lookout.local');
    const pathname = parsed.pathname;

    /* ---------------- GET /health ---------------- */
    if (req.method === 'GET' && pathname === '/health') {
      const summary = store.summary();
      return json(res, 200, {
        ok: true,
        configError: configError || null,
        targets: config ? config.targets.length : 0,
        openFindings: summary.open,
        bySeverity: summary.bySeverity,
        assets: summary.assets
      });
    }

    /* ---------------- GET /assets ---------------- */
    if (req.method === 'GET' && pathname === '/assets') {
      const target = parsed.searchParams.get('target') || '';
      const assets = target ? store.listAssets({ target, limit: 500 }) : store.listAssets({ limit: 500 });
      return json(res, 200, { assets, count: assets.length });
    }

    /* ---------------- GET /scans ---------------- */
    if (req.method === 'GET' && pathname === '/scans') {
      const limit = Number(parsed.searchParams.get('limit') || 20);
      const scans = store.listRuns(limit);
      return json(res, 200, { scans, count: scans.length });
    }

    /* ---------------- GET /findings ---------------- */
    if (req.method === 'GET' && pathname === '/findings') {
      const state = parsed.searchParams.get('state') || '';
      const filters = {};
      if (state === 'open' || state === 'new') filters.status = 'open';
      if (state === 'resolved') filters.status = 'resolved';
      const target = parsed.searchParams.get('target');
      if (target) filters.target = target;
      const severity = parsed.searchParams.get('severity');
      if (severity) filters.severity = severity;
      const findings = store.listFindings(filters);
      return json(res, 200, { findings, count: findings.length });
    }

    /* ---------------- POST /scans ---------------- */
    if (req.method === 'POST' && pathname === '/scans') {
      if (scanning) return error(res, 409, 'scan-running', 'A scan is already running. Try again when it finishes.');
      if (!config || !config.ok) return error(res, 500, 'config-invalid', configError || 'lookout config is invalid');

      let targetName = '';
      try {
        const body = await readBody(req);
        if (body.trim()) {
          const parsedBody = JSON.parse(body);
          targetName = String(parsedBody.target || '');
        }
      } catch (err) {
        // ignore bad body; fall back to query param
      }
      if (!targetName) targetName = parsed.searchParams.get('target') || '';

      const targets = config.targets.filter((t) => !targetName || t.name === targetName);
      if (!targets.length) return error(res, 404, 'no-such-target', 'No authorised target named "' + targetName + '"');

      scanning = true;
      const runId = store.startRun({ targets: targets.map((t) => t.name), tools: [] });
      let overall = { newCount: 0, openCount: 0, resolvedCount: 0, newAssets: 0, error: null, newFindings: [] };
      const previousByTarget = new Map();
      for (const t of targets) previousByTarget.set(t.name, store.openFindings(t.name));

      try {
        for (const target of targets) {
          assertAuthorized(target);
          const result = await scanTarget(target, runId);
          overall.newAssets += result.newAssets || 0;
          overall.tools = (overall.tools || []).concat(result.tools || []);
          overall.newFindings = overall.newFindings.concat(result.findings || []);

          const current = withFingerprints(result.findings);
          const previous = previousByTarget.get(target.name) || new Map();
          const finalDiff = diffFindings(previous, current);
          const seenIds = new Set(current.map((f) => f.id));
          const toResolve = [];
          for (const [id] of previous) if (!seenIds.has(id)) toResolve.push(id);
          const resolvedCount = store.resolveMissing(toResolve);
          overall.newCount += finalDiff.new.length;
          overall.resolvedCount += resolvedCount;
        }
        overall.openCount = 0;
        for (const t of targets) overall.openCount += store.openFindings(t.name).size;
      } catch (err) {
        overall.error = String(err.message || err);
      } finally {
        scanning = false;
        store.finishRun(runId, {
          status: overall.error ? 'error' : 'ok',
          newCount: overall.newCount,
          openCount: overall.openCount,
          resolvedCount: overall.resolvedCount,
          newAssets: overall.newAssets
        });
        try {
          if (overall.newFindings.length) {
            await alertOnDiff({ new: overall.newFindings, resolved: [] }, notifyConfig());
          }
        } catch (err) {
          /* alerting must never break a scan */
        }
      }

      return json(res, 200, { runId, ...overall });
    }

    /* ---------------- GET /api-surface ---------------- */
    if (req.method === 'GET' && pathname === '/api-surface') {
      const target = parsed.searchParams.get('target') || '';
      const filters = target ? { target } : {};
      const assets = store.listAssets(filters);
      const servers = {};
      for (const a of assets) {
        if (a.server) servers[a.server] = (servers[a.server] || 0) + 1;
      }
      return json(res, 200, {
        assets: assets.map((a) => ({ host: a.host, url: a.url, status: a.status, server: a.server, source: a.source })),
        servers,
        count: assets.length
      });
    }

    return error(res, 404, 'not-found', 'Unknown endpoint: ' + req.method + ' ' + pathname);
  } catch (err) {
    error(res, 500, 'internal', String(err.message || err));
  }
});

function listen(port, host) {
  return new Promise((resolve) => {
    server.listen(port, host, () => resolve(server.address()));
  });
}

function close() {
  return new Promise((resolve) => server.close(() => resolve()));
}

export { server, listen, close, store, scanTarget };

if (process.argv[1] && process.argv[1].endsWith('src/app.js')) {
  const port = Number(process.env.PORT || 4123);
  const host = process.env.HOST || '127.0.0.1';
  listen(port, host).then((addr) => {
    process.stdout.write('lookout API listening on ' + addr.address + ':' + addr.port + '\n');
  });
}
