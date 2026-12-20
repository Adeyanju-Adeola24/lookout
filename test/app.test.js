import assert from 'node:assert/strict';
import http from 'node:http';
import { listen, close } from '../src/app.js';

const PORT = 4199;
let addr;

async function req(method, pathname, body) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const r = http.request({
      hostname: '127.0.0.1', port: PORT, method, path: pathname,
      headers: data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {}
    }, (res) => {
      let chunks = '';
      res.on('data', (c) => chunks += c);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: chunks }));
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

(async () => {
  addr = await listen(PORT, '127.0.0.1');

  // /health
  const h = await req('GET', '/health');
  assert.strictEqual(h.status, 200, 'health 200');
  const hj = JSON.parse(h.body);
  assert.ok(hj.ok, 'health ok');
  assert.ok(typeof hj.openFindings === 'number');

  // /assets
  const a = await req('GET', '/assets');
  assert.strictEqual(a.status, 200, 'assets 200');
  assert.ok(Array.isArray(JSON.parse(a.body).assets));

  // /scans
  const s = await req('GET', '/scans');
  assert.strictEqual(s.status, 200, 'scans 200');
  assert.ok(Array.isArray(JSON.parse(s.body).scans));

  // /findings
  const f = await req('GET', '/findings');
  assert.strictEqual(f.status, 200, 'findings 200');
  assert.ok(Array.isArray(JSON.parse(f.body).findings));

  // /api-surface
  const surf = await req('GET', '/api-surface');
  assert.strictEqual(surf.status, 200, 'api-surface 200');
  const surfj = JSON.parse(surf.body);
  assert.ok(typeof surfj.count === 'number');

  // unknown endpoint -> 404 with consistent error shape
  const unk = await req('GET', '/nope');
  assert.strictEqual(unk.status, 404, 'unknown endpoint 404');
  const unkj = JSON.parse(unk.body);
  assert.ok(unkj.error && unkj.error.code === 'not-found', 'consistent error shape');

  // POST /scans with no targets -> 404 (config has none by default)
  const post = await req('POST', '/scans', { target: 'does-not-exist' });
  assert.strictEqual(post.status, 404, 'no such target 404');
  const postj = JSON.parse(post.body);
  assert.ok(postj.error && postj.error.code === 'no-such-target');

  await close();
  console.log('ok app.test.js — all endpoints return 200, errors use {error:{code,message}}');
})().catch((err) => { console.error(err); process.exit(1); });
