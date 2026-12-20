import assert from 'node:assert/strict';
import { checkUrl } from '../src/checks.js';

/* checkUrl always returns an array, never throws on a URL it can reach.
   Against a local listener we can't control, so we test the shape and
   the unreachable path (which must produce a finding, not a crash). */

const unreachable = await checkUrl({ host: '127.0.0.1', url: 'http://127.0.0.1:9/' });
assert.ok(Array.isArray(unreachable), 'returns an array');
const hasUnreachable = unreachable.some((f) => f.check === 'unreachable');
assert.ok(hasUnreachable, 'unreachable target yields a finding');
assert.ok(unreachable.some((f) => f.severity === 'high'), 'unreachable is high severity');
assert.ok(unreachable.every((f) => f.host && f.url && f.title && f.detail), 'every finding has required fields');

console.log('ok checks.test.js —', unreachable.length, 'finding(s) for unreachable target');
