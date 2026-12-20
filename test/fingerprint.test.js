import assert from 'node:assert/strict';
import { fingerprint, withFingerprints, diffFindings } from '../src/fingerprint.js';

/* Fingerprint is stable: the same logical finding always gives the same id,
   even when the detail text changes (e.g. "expires in 12 days" vs 11 days). */

const a = { source: 'lookout', check: 'tls-cert-expiry', host: 'example.com', url: 'https://example.com/' };
const b = { source: 'lookout', check: 'tls-cert-expiry', host: 'example.com', url: 'https://example.com/' };
assert.strictEqual(fingerprint(a), fingerprint(b), 'same finding -> same id');
assert.strictEqual(fingerprint(a).length, 16, 'id is 16 hex chars');

/* Changing the host or check changes the id. */
const c = { ...a, host: 'other.com' };
assert.notStrictEqual(fingerprint(a), fingerprint(c), 'different host -> different id');

/* diffFindings: new / open / resolved — use real fingerprints as keys. */
const still = { check: 'tls-cert-expiry', host: 'example.com', url: 'https://example.com/', title: 'still here' };
const stillId = fingerprint(still);
const previous = new Map([[stillId, { id: stillId, title: 'old detail' }]]);
const current = [
  { ...still, title: 'still here' }, // open (same fingerprint as previous)
  { check: 'missing-hsts', host: 'example.com', url: 'https://example.com/', title: 'brand new' } // new
];
const diff = diffFindings(previous, current);
assert.strictEqual(diff.new.length, 1, 'one new finding');
assert.strictEqual(diff.open.length, 1, 'one still-open finding');
assert.strictEqual(diff.resolved.length, 0, 'none resolved');
assert.strictEqual(diff.new[0].title, 'brand new');
assert.strictEqual(diff.open[0].id, stillId);

/* Resolved: seen before, gone now. */
const diff2 = diffFindings(new Map([['real-id', { id: 'real-id' }]]), []);
assert.strictEqual(diff2.resolved.length, 1, 'one resolved finding');

/* withFingerprints stamps every finding. */
const stamped = withFingerprints([{ check: 'x', host: 'h', url: 'u' }]);
assert.ok(stamped[0].id && stamped[0].id.length === 16, 'fingerprint stamped');

console.log('ok fingerprint.test.js');
