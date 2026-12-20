/* =====================================================================
   db.js — the SQLite storage layer for lookout.

   Four tables:
     targets   the authorised assets being watched
     assets    the inventory: every host and URL seen, with when it
               first and last showed up
     findings  exposure problems, with a stable fingerprint so a finding
               can be tracked from "new" to "open" to "resolved"
     runs      one row per scan, with the counters for that run
   ===================================================================== */
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

function ensureDir(file) {
  const dir = path.dirname(file);
  try { fs.mkdirSync(dir, { recursive: true }); } catch (err) { /* dir may exist */ }
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS targets (
  name        TEXT PRIMARY KEY,
  hosts       TEXT NOT NULL,
  urls        TEXT NOT NULL,
  severity    TEXT NOT NULL DEFAULT 'low,medium,high,critical',
  notes       TEXT NOT NULL DEFAULT '',
  authorized  INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
  id          TEXT PRIMARY KEY,
  target      TEXT NOT NULL,
  host        TEXT NOT NULL,
  url         TEXT NOT NULL,
  status      INTEGER,
  title       TEXT NOT NULL DEFAULT '',
  server      TEXT NOT NULL DEFAULT '',
  tech        TEXT NOT NULL DEFAULT '',
  source      TEXT NOT NULL DEFAULT '',
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS assets_target ON assets (target);
CREATE UNIQUE INDEX IF NOT EXISTS assets_target_url ON assets (target, url);

CREATE TABLE IF NOT EXISTS findings (
  id          TEXT PRIMARY KEY,
  target      TEXT NOT NULL,
  source      TEXT NOT NULL,
  check_name  TEXT NOT NULL,
  severity    TEXT NOT NULL,
  host        TEXT NOT NULL,
  url         TEXT NOT NULL DEFAULT '',
  title       TEXT NOT NULL,
  detail      TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'open',
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  resolved_at TEXT,
  run_id      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS findings_target ON findings (target);
CREATE INDEX IF NOT EXISTS findings_status ON findings (status);
CREATE INDEX IF NOT EXISTS findings_severity ON findings (severity);

CREATE TABLE IF NOT EXISTS runs (
  id             TEXT PRIMARY KEY,
  started_at     TEXT NOT NULL,
  finished_at    TEXT,
  status         TEXT NOT NULL DEFAULT 'running',
  targets        TEXT NOT NULL DEFAULT '',
  tools          TEXT NOT NULL DEFAULT '',
  new_count      INTEGER NOT NULL DEFAULT 0,
  open_count     INTEGER NOT NULL DEFAULT 0,
  resolved_count INTEGER NOT NULL DEFAULT 0,
  new_assets     INTEGER NOT NULL DEFAULT 0,
  error          TEXT
);
`;

const SEVERITY_ORDER = ['none', 'info', 'low', 'medium', 'high', 'critical'];

export class LookoutStore {
  /** @param {string} file path of the SQLite file */
  constructor(file) {
    ensureDir(file);
    this.db = new DatabaseSync(file);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec(SCHEMA);
  }

  close() {
    try {
      this.db.close();
    } catch (err) {
      /* already closed */
    }
  }

  /* -------------------- targets -------------------- */

  /** Insert or update a target. @param {object} target */
  upsertTarget(target) {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO targets (name, hosts, urls, severity, notes, authorized, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(name) DO UPDATE SET
           hosts = excluded.hosts,
           urls = excluded.urls,
           severity = excluded.severity,
           notes = excluded.notes,
           authorized = excluded.authorized`
      )
      .run(
        String(target.name),
        JSON.stringify(target.hosts || []),
        JSON.stringify(target.urls || []),
        String(target.severity || 'low,medium,high,critical'),
        String(target.notes || ''),
        target.authorized ? 1 : 0,
        now
      );
    return this.getTarget(target.name);
  }

  /** @param {string} name */
  getTarget(name) {
    const row = this.db.prepare('SELECT * FROM targets WHERE name = ?').get(String(name));
    return row ? this.hydrateTarget(row) : null;
  }

  /** @returns {object[]} */
  listTargets() {
    return this.db.prepare('SELECT * FROM targets ORDER BY name').all().map((row) => this.hydrateTarget(row));
  }

  hydrateTarget(row) {
    return {
      name: row.name,
      hosts: safeJson(row.hosts, []),
      urls: safeJson(row.urls, []),
      severity: row.severity,
      notes: row.notes,
      authorized: Boolean(row.authorized),
      createdAt: row.created_at
    };
  }

  /* -------------------- assets -------------------- */

  /**
   * Record an asset. Returns true when the asset is new to this target.
   * @param {{target: string, host: string, url: string, status?: number, title?: string, server?: string, tech?: string, source?: string}} asset
   */
  upsertAsset(asset) {
    const now = new Date().toISOString();
    const id = asset.target + '|' + asset.url;
    const existing = this.db.prepare('SELECT id, first_seen FROM assets WHERE id = ?').get(id);
    if (existing) {
      this.db
        .prepare(
          `UPDATE assets SET status = ?, title = ?, server = ?, tech = ?, source = ?, last_seen = ?
           WHERE id = ?`
        )
        .run(
          asset.status === undefined ? null : Number(asset.status),
          String(asset.title || ''),
          String(asset.server || ''),
          String(asset.tech || ''),
          String(asset.source || ''),
          now,
          id
        );
      return false;
    }
    this.db
      .prepare(
        `INSERT INTO assets (id, target, host, url, status, title, server, tech, source, first_seen, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        String(asset.target),
        String(asset.host || ''),
        String(asset.url),
        asset.status === undefined ? null : Number(asset.status),
        String(asset.title || ''),
        String(asset.server || ''),
        String(asset.tech || ''),
        String(asset.source || ''),
        now,
        now
      );
    return true;
  }

  /** @param {{target?: string, limit?: number}} filters */
  listAssets(filters = {}) {
    const where = [];
    const params = [];
    if (filters.target) {
      where.push('target = ?');
      params.push(String(filters.target));
    }
    const limit = Math.min(Math.max(Number(filters.limit) || 100, 1), 1000);
    const sql =
      'SELECT * FROM assets' +
      (where.length ? ' WHERE ' + where.join(' AND ') : '') +
      ' ORDER BY last_seen DESC LIMIT ?';
    params.push(limit);
    return this.db.prepare(sql).all(...params).map((row) => ({
      id: row.id,
      target: row.target,
      host: row.host,
      url: row.url,
      status: row.status === null ? null : Number(row.status),
      title: row.title,
      server: row.server,
      tech: row.tech,
      source: row.source,
      firstSeen: row.first_seen,
      lastSeen: row.last_seen
    }));
  }

  /** Number of assets known for a target. @param {string} target */
  countAssets(target) {
    const row = this.db
      .prepare('SELECT COUNT(*) AS n FROM assets WHERE target = ?')
      .get(String(target));
    return row ? Number(row.n) : 0;
  }

  /* -------------------- findings -------------------- */

  /**
   * Record a finding. Returns 'new' the first time it is seen, 'open'
   * when it is still there, and 'resolved' when it was open and is now
   * gone.
   * @param {object} finding
   * @param {string} runId
   */
  upsertFinding(finding, runId) {
    const now = new Date().toISOString();
    const row = this.db.prepare('SELECT id, status FROM findings WHERE id = ?').get(finding.id);
    if (!row) {
      this.db
        .prepare(
          `INSERT INTO findings (id, target, source, check_name, severity, host, url, title, detail, status, first_seen, last_seen, resolved_at, run_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, NULL, ?)`
        )
        .run(
          finding.id,
          String(finding.target),
          String(finding.source || 'lookout'),
          String(finding.check || finding.checkName || 'unknown'),
          String(finding.severity || 'info'),
          String(finding.host || ''),
          String(finding.url || ''),
          String(finding.title || ''),
          String(finding.detail || ''),
          now,
          now,
          String(runId || '')
        );
      return 'new';
    }
    if (row.status === 'resolved') {
      this.db
        .prepare(
          `UPDATE findings SET status = 'open', last_seen = ?, resolved_at = NULL, severity = ?, title = ?, detail = ?, run_id = ?
           WHERE id = ?`
        )
        .run(now, String(finding.severity || 'info'), String(finding.title || ''), String(finding.detail || ''), String(runId || ''), finding.id);
      return 'new';
    }
    this.db
      .prepare(
        `UPDATE findings SET last_seen = ?, severity = ?, title = ?, detail = ?, run_id = ?
         WHERE id = ?`
      )
      .run(now, String(finding.severity || 'info'), String(finding.title || ''), String(finding.detail || ''), String(runId || ''), finding.id);
    return 'open';
  }

  /** Mark findings that were not seen in this run as resolved. @param {string[]} ids */
  resolveMissing(ids) {
    if (!ids.length) return 0;
    const now = new Date().toISOString();
    const statement = this.db.prepare(
      "UPDATE findings SET status = 'resolved', resolved_at = ? WHERE id = ? AND status = 'open'"
    );
    let count = 0;
    for (const id of ids) {
      count += Number(statement.run(now, id).changes || 0);
    }
    return count;
  }

  /** @param {{status?: string, severity?: string, target?: string, limit?: number}} filters */
  listFindings(filters = {}) {
    const where = [];
    const params = [];
    if (filters.status) {
      where.push('status = ?');
      params.push(String(filters.status));
    }
    if (filters.severity) {
      where.push('severity = ?');
      params.push(String(filters.severity));
    }
    if (filters.target) {
      where.push('target = ?');
      params.push(String(filters.target));
    }
    const limit = Math.min(Math.max(Number(filters.limit) || 100, 1), 1000);
    const sql =
      'SELECT * FROM findings' +
      (where.length ? ' WHERE ' + where.join(' AND ') : '') +
      ' ORDER BY first_seen DESC LIMIT ?';
    params.push(limit);
    return this.db.prepare(sql).all(...params).map((row) => ({
      id: row.id,
      target: row.target,
      source: row.source,
      check: row.check_name,
      severity: row.severity,
      host: row.host,
      url: row.url,
      title: row.title,
      detail: row.detail,
      status: row.status,
      firstSeen: row.first_seen,
      lastSeen: row.last_seen,
      resolvedAt: row.resolved_at,
      runId: row.run_id
    }));
  }

  /** @param {string} id */
  getFinding(id) {
    const row = this.db.prepare('SELECT * FROM findings WHERE id = ?').get(String(id));
    if (!row) return null;
    return this.listFindings({ limit: 1 }).find((finding) => finding.id === row.id) || null;
  }

  /** Open findings for a target, as a map of id to finding. @param {string} target */
  openFindings(target) {
    const findings = this.listFindings({ status: 'open', target, limit: 1000 });
    const map = new Map();
    findings.forEach((finding) => map.set(finding.id, finding));
    return map;
  }

  /** Counts by severity for the open findings. */
  summary() {
    const rows = this.db.prepare("SELECT severity, COUNT(*) AS n FROM findings WHERE status = 'open' GROUP BY severity").all();
    const summary = { open: 0, bySeverity: {} };
    rows.forEach((row) => {
      summary.bySeverity[row.severity] = Number(row.n);
      summary.open += Number(row.n);
    });
    summary.assets = Number(this.db.prepare('SELECT COUNT(*) AS n FROM assets').get().n);
    summary.targets = Number(this.db.prepare('SELECT COUNT(*) AS n FROM targets').get().n);
    return summary;
  }

  /* -------------------- runs -------------------- */

  /** @param {{targets: string[], tools: string[]}} info */
  startRun(info) {
    const id = 'run_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 8);
    this.db
      .prepare('INSERT INTO runs (id, started_at, status, targets, tools) VALUES (?, ?, ?, ?, ?)')
      .run(id, new Date().toISOString(), 'running', JSON.stringify(info.targets || []), JSON.stringify(info.tools || []));
    return id;
  }

  /** @param {string} id */
  finishRun(id, patch) {
    this.db
      .prepare(
        `UPDATE runs SET finished_at = ?, status = ?, new_count = ?, open_count = ?, resolved_count = ?, new_assets = ?, error = ?
         WHERE id = ?`
      )
      .run(
        new Date().toISOString(),
        String(patch.status || 'ok'),
        Number(patch.newCount || 0),
        Number(patch.openCount || 0),
        Number(patch.resolvedCount || 0),
        Number(patch.newAssets || 0),
        patch.error === undefined ? null : String(patch.error),
        String(id)
      );
    return this.getRun(id);
  }

  /** @param {string} id */
  getRun(id) {
    const row = this.db.prepare('SELECT * FROM runs WHERE id = ?').get(String(id));
    return row ? this.hydrateRun(row) : null;
  }

  /** @param {number} limit */
  listRuns(limit = 20) {
    return this.db
      .prepare('SELECT * FROM runs ORDER BY started_at DESC LIMIT ?')
      .all(Math.min(Math.max(Number(limit) || 20, 1), 200))
      .map((row) => this.hydrateRun(row));
  }

  hydrateRun(row) {
    return {
      id: row.id,
      startedAt: row.started_at,
      finishedAt: row.finished_at,
      status: row.status,
      targets: safeJson(row.targets, []),
      tools: safeJson(row.tools, []),
      newCount: Number(row.new_count),
      openCount: Number(row.open_count),
      resolvedCount: Number(row.resolved_count),
      newAssets: Number(row.new_assets),
      error: row.error
    };
  }
}

/** Sort key so severities can be compared. @param {string} severity */
export function severityRank(severity) {
  const index = SEVERITY_ORDER.indexOf(String(severity).toLowerCase());
  return index === -1 ? 0 : index;
}

function safeJson(text, fallback) {
  try {
    const parsed = JSON.parse(text);
    return parsed === null || parsed === undefined ? fallback : parsed;
  } catch (err) {
    return fallback;
  }
}
