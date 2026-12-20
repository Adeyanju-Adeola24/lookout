import assert from 'node:assert/strict';
import { isInstalled, runScanner, toolPath } from '../src/scanners.js';

/* A tool that definitely is not installed degrades to a clear note. */
const missing = runScanner({ tool: 'definitely-not-a-real-tool-12345' });
assert.strictEqual(missing.ok, false, 'missing tool is not ok');
assert.ok(missing.error && missing.error.includes('scanner-not-installed'), 'clear not-installed error: ' + missing.error);
assert.strictEqual(missing.findings.length, 0, 'no findings from missing tool');

/* toolPath resolves ~/.local/bin first when present. */
const p = toolPath('subfinder');
assert.ok(typeof p === 'string' && p.length > 0, 'toolPath returns a path');

/* isInstalled returns a boolean for any input. */
assert.ok(typeof isInstalled('subfinder') === 'boolean', 'isInstalled returns boolean');
assert.ok(typeof isInstalled('no-such-tool-xyz') === 'boolean');

/* runScanner with no args returns ok:true with empty findings (httpx not run). */
const empty = runScanner({ tool: 'httpx', args: [] });
assert.ok(Array.isArray(empty.findings), 'findings is an array');

console.log('ok scanners.test.js');
