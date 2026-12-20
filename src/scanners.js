/* =====================================================================
   scanners.js — optional external scanner wrappers for lookout.

   subfinder, httpx and nuclei are MIT-licensed ProjectDiscovery tools.
   Each wrapper:
     * is given an explicit allow-list of hosts/domains (never a CIDR walk)
     * runs with a timeout and an output cap
     * parses its output into the standard finding shape
     * degrades to a "scanner not installed" note when the binary is missing

   Only targets already authorised by targets.js may be scanned.
   ===================================================================== */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const DEFAULT_TIMEOUT_MS = 120000;
const DEFAULT_OUTPUT_CAP = 200 * 1024; // 200 KB of tool output

/** Which binaries we know how to run. */
const BIN = {
  subfinder: 'subfinder',
  httpx: 'httpx',
  nuclei: 'nuclei',
  naabu: 'naabu',
  katana: 'katana'
};

/** Resolve a tool binary path, checking PATH then ~/.local/bin. */
export function toolPath(name) {
  const direct = BIN[name] || name;
  const local = path.join(process.env.HOME || os.homedir(), '.local', 'bin', direct);
  if (fs.existsSync(local) && fs.statSync(local).isFile()) return local;
  return direct;
}

/** Is a binary present and executable? */
export function isInstalled(name) {
  try {
    execFileSync(toolPath(name), ['-version'], {
      encoding: 'utf8', timeout: 15000, stdio: ['ignore', 'pipe', 'pipe']
    });
    return true;
  } catch (err) {
    return false;
  }
}

/** Run one scanner binary safely. Returns { ok, findings: [], output, error }. */
export function runScanner({ tool, args = [], timeoutMs = DEFAULT_TIMEOUT_MS, outputCap = DEFAULT_OUTPUT_CAP }) {
  const binary = toolPath(tool);
  let output = '';
  try {
    const result = execFileSync(binary, args, {
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: outputCap,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    output = String(result || '');
  } catch (err) {
    // Non-zero exit often just means "nothing found" for these tools;
    // capture whatever stdout they wrote before dying.
    output = String((err && err.stdout) || '');
    const message = String((err && err.message) || err);
    if (message.includes('ENOENT') || message.includes('not found')) {
      return { ok: false, findings: [], output: '', error: 'scanner-not-installed: ' + tool };
    }
    if (message.includes('timeout')) {
      return { ok: false, findings: [], output, error: 'scanner-timeout: ' + tool };
    }
  }

  return { ok: true, findings: parseScannerOutput(tool, output), output };
}

/** subfinder on one domain — subdomain discovery, owned domain only. */
export function subfinderScan(domain, { timeoutMs, outputCap } = {}) {
  if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) {
    return { ok: false, findings: [], output: '', error: 'invalid domain' };
  }
  const result = runScanner({
    tool: 'subfinder',
    args: ['-d', domain, '-silent', '-timeout', '30'],
    timeoutMs, outputCap
  });
  const findings = result.findings.map((line) => ({
    check: 'subdomain-discovered',
    severity: 'info',
    host: line,
    url: 'https://' + line + '/',
    title: 'Subdomain discovered: ' + line,
    detail: 'subfinder found ' + line + ' under the authorised domain ' + domain + '.'
  }));
  return { ...result, findings };
}

/** httpx on a list of URLs — live HTTP probing. */
export function httpxScan(urls, { timeoutMs, outputCap } = {}) {
  if (!Array.isArray(urls) || !urls.length) {
    return { ok: false, findings: [], output: '', error: 'no urls' };
  }
  const tmp = os.tmpdir() + '/lookout-httpx-' + Date.now() + '.txt';
  fs.writeFileSync(tmp, urls.join('\n') + '\n');
  try {
    const result = runScanner({
      tool: 'httpx',
      args: ['-l', tmp, '-silent', '-status-code', '-title', '-td', '5000'],
      timeoutMs, outputCap
    });
    const findings = result.findings.map((line) => {
      const m = line.match(/^(\S+)\s+\[(\d{3})\]\s+\[(.*)\]$/);
      return {
        check: 'http-probe',
        severity: 'info',
        host: m ? new URL(m[1]).hostname : line,
        url: m ? m[1] : line,
        title: 'HTTP probe: ' + line,
        detail: 'httpx reached ' + line + (m ? ' (HTTP ' + m[2] + ', title: ' + m[3] + ')' : '')
      };
    });
    return { ...result, findings };
  } finally {
    try { fs.unlinkSync(tmp); } catch (err) { /* ignore */ }
  }
}

/** nuclei on a list of URLs — templates against owned hosts only. */
export function nucleiScan(urls, { timeoutMs, outputCap, templates } = {}) {
  if (!Array.isArray(urls) || !urls.length) {
    return { ok: false, findings: [], output: '', error: 'no urls' };
  }
  const tmp = os.tmpdir() + '/lookout-nuclei-' + Date.now() + '.txt';
  fs.writeFileSync(tmp, urls.join('\n') + '\n');
  try {
    const args = ['-l', tmp, '-silent', '-severity', 'info,low,medium,high,critical'];
    if (templates && Array.isArray(templates) && templates.length) args.push('-t', templates.join(','));
    const result = runScanner({ tool: 'nuclei', args, timeoutMs, outputCap });
    const findings = result.findings.map((line) => {
      const m = line.match(/^\[([a-z]+)\]\s+(.*)\s+\[(.*)\]$/);
      return {
        check: 'nuclei-finding',
        severity: m ? (m[1] === 'critical' ? 'critical' : m[1] === 'high' ? 'high' : m[1] === 'medium' ? 'medium' : m[1] === 'low' ? 'low' : 'info') : 'info',
        host: m ? (new URL(m[2] || '').hostname || m[2]) : line,
        url: m ? (m[2] || line) : line,
        title: 'nuclei: ' + (m ? m[2] : line),
        detail: 'nuclei reported ' + line
      };
    });
    return { ...result, findings };
  } finally {
    try { fs.unlinkSync(tmp); } catch (err) { /* ignore */ }
  }
}

/** Parse line-oriented tool output into trimmed non-empty lines. */
function parseScannerOutput(tool, output) {
  return String(output || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}
