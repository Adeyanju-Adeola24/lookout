import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LookoutStore } from '../src/db.js';

const file = path.join(os.tmpdir(), 'lookout-test-' + Date.now() + '.db');
const store = new LookoutStore(file);

/* Target upsert. */
store.upsertTarget({ name: 'alpha', hosts: ['a.com'], urls: ['https://a.com/'], authorized: true });
const t = store.getTarget('alpha');
assert.ok(t, 'target stored');
assert.strictEqual(t.authorized, true);
assert.deepStrictEqual(t.hosts, ['a.com']);

store.upsertTarget({ name: 'alpha', hosts: ['a.com', 'b.com'], urls: [], authorized: true });
const t2 = store.getTarget('alpha');
assert.deepStrictEqual(t2.hosts, ['a.com', 'b.com'], 'target updated');

/* Finding lifecycle: new -> open -> resolved. */
const runId = 'run_1';
const f = { id: 'fp_alpha_1', target: 'alpha', check: 'tls-cert-expiry', severity: 'high', host: 'a.com', url: 'https://a.com/', title: 'Cert', detail: 'x' };
assert.strictEqual(store.upsertFinding(f, runId), 'new', 'first sighting is new');
assert.strictEqual(store.upsertFinding(f, runId), 'open', 'repeat sighting is open');

const all = store.listFindings({ status: 'open' });
assert.ok(all.some((x) => x.id === 'fp_alpha_1'), 'finding is open');

assert.strictEqual(store.resolveMissing(['fp_alpha_1']), 1, 'resolved missing finding');
const stillOpen = store.listFindings({ status: 'open', target: 'alpha' });
assert.strictEqual(stillOpen.length, 0, 'finding no longer open');

/* Asset upsert: new then not new. */
assert.ok(store.upsertAsset({ target: 'alpha', host: 'a.com', url: 'https://a.com/', status: 200 }), 'new asset');
assert.ok(!store.upsertAsset({ target: 'alpha', host: 'a.com', url: 'https://a.com/', status: 200 }), 'repeat asset not new');

/* Summary. */
const summary = store.summary();
assert.ok(typeof summary.open === 'number');
assert.ok(typeof summary.assets === 'number');
assert.ok(typeof summary.targets === 'number');

/* Runs. */
const rid = store.startRun({ targets: ['alpha'], tools: [] });
const run = store.getRun(rid);
assert.ok(run, 'run stored');
assert.strictEqual(run.status, 'running');
store.finishRun(rid, { status: 'ok', newCount: 1, openCount: 0, resolvedCount: 1, newAssets: 0 });
const finished = store.getRun(rid);
assert.strictEqual(finished.status, 'ok');
assert.strictEqual(finished.newCount, 1);

store.close();
try { fs.unlinkSync(file); } catch (err) { /* ignore */ }
console.log('ok db.test.js');
