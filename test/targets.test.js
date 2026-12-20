import assert from 'node:assert/strict';
import { validateConfig, assertAuthorized, urlAllowed } from '../src/targets.js';

/* Authorised, in-date target passes. */
const good = {
  targets: [{
    name: 'example',
    hosts: ['example.com'],
    urls: ['https://example.com/'],
    authorized: true
  }]
};
const checked = validateConfig(good);
assert.ok(checked.ok, 'authorised target validates');
assert.strictEqual(checked.targets.length, 1);
assert.ok(checked.targets[0].authorized);
assertAuthorized(checked.targets[0]);

/* Not authorised -> refused. */
const bad = { targets: [{ name: 'example', hosts: ['example.com'], authorized: false }] };
const refused = validateConfig(bad);
assert.ok(!refused.ok, 'unauthorised target is refused');
assert.ok(refused.errors.some((e) => e.includes('not marked authorized')), 'unauthorised target is refused: ' + JSON.stringify(refused.errors));

try {
  assertAuthorized({ name: 'x', authorized: false });
  assert.fail('should have thrown');
} catch (err) {
  assert.ok(err.message.includes('not authorised'));
}

/* Expired authorisation -> refused. */
const expired = {
  targets: [{
    name: 'example',
    hosts: ['example.com'],
    authorized: true,
    authorizationExpires: '2000-01-01T00:00:00Z'
  }]
};
const refusedExpired = validateConfig(expired, new Date('2026-01-01'));
assert.ok(!refusedExpired.ok, 'expired authorisation is refused');

/* urlAllowed: subdomain of an allowed host is allowed. */
assert.ok(urlAllowed('https://api.example.com/', ['example.com']), 'subdomain allowed');
assert.ok(!urlAllowed('https://evil.com/', ['example.com']), 'unrelated host refused');
assert.ok(!urlAllowed('ftp://example.com/', ['example.com']), 'non-http refused');

/* Missing hosts/urls -> refused. */
const empty = validateConfig({ targets: [{ name: 'x', authorized: true }] });
assert.ok(!empty.ok, 'target with no hosts or urls is refused');

console.log('ok targets.test.js');
