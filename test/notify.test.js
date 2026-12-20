import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { notifyConfig, telegram, fileAlert, alertOnDiff } from '../src/notify.js';

/* No token configured -> telegram skips, never throws. */
const cfg = notifyConfig();
assert.ok(typeof cfg.botToken === 'string');

const t = await telegram('lookout test message', cfg);
assert.ok(t.skipped || typeof t.ok === 'boolean', 'telegram resolves without crashing');

/* File alert writes JSON lines. */
const alertsFile = path.join(os.tmpdir(), 'lookout-alerts-' + Date.now() + '.jsonl');
const finding = {
  check: 'tls-cert-expiry',
  severity: 'high',
  host: 'example.com',
  url: 'https://example.com/',
  title: 'Cert expiring soon',
  detail: '10 days remaining'
};
const r = fileAlert(finding, { alertsFile });
assert.strictEqual(r.ok, true, 'file alert ok');
assert.strictEqual(r.written, 1, 'one line written');

const r2 = fileAlert([finding, { ...finding, check: 'missing-hsts' }], { alertsFile });
assert.strictEqual(r2.written, 2, 'two lines written');

const content = fs.readFileSync(alertsFile, 'utf8');
const lines = content.trim().split('\n');
assert.strictEqual(lines.length, 3, 'three lines total');
const parsed = JSON.parse(lines[0]);
assert.strictEqual(parsed.check, 'tls-cert-expiry');
assert.ok(parsed.at, 'timestamp present');

/* alertOnDiff with empty diff resolves cleanly. */
const alert = await alertOnDiff({ new: [], resolved: [] }, cfg);
assert.ok(alert.telegram.skipped, 'telegram skipped with no token');
assert.ok(alert.file.ok || alert.file.skipped, 'file alert resolves');

try { fs.unlinkSync(alertsFile); } catch (err) { /* ignore */ }
console.log('ok notify.test.js');
