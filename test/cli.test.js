import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';

const CLI = path.join(process.cwd(), 'bin', 'lookout.js');

/* --help exits 0 and prints usage. */
let out = execFileSync('node', [CLI, '--help'], { encoding: 'utf8' });
assert.ok(out.includes('lookout — continuous exposure monitor'), 'help prints');
assert.ok(out.includes('scan'), 'help lists scan');
assert.ok(out.includes('serve'), 'help lists serve');

/* Unknown command exits 2. */
try {
  execFileSync('node', [CLI, 'frobnicate'], { encoding: 'utf8' });
  assert.fail('should have thrown');
} catch (err) {
  assert.strictEqual(err.status, 2, 'unknown command -> exit 2');
  assert.ok(err.stderr && err.stderr.includes('unknown command'), 'clear error: ' + err.stderr);
}

/* No args -> help -> exit 0. */
out = execFileSync('node', [CLI], { encoding: 'utf8' });
assert.ok(out.includes('Usage:'), 'no args shows usage');

console.log('ok cli.test.js');
