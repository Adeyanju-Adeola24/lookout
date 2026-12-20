/* =====================================================================
   checks.js — own exposure checks for lookout.

   Every check runs against a single URL and returns a list of findings
   in the standard shape:
     { check, severity, host, url, title, detail }
   Severities: info, low, medium, high, critical.
   ===================================================================== */
import tls from 'node:tls';
import https from 'node:https';
import http from 'node:http';
import url from 'node:url';

const DAYS_MS = 24 * 60 * 60 * 1000;

/** Fetch a URL and return { status, headers, body } or throw. */
export function fetchUrl(targetUrl, { timeoutMs = 8000 } = {}) {
  const parsed = new URL(targetUrl);
  const isHttps = parsed.protocol === 'https:';
  const mod = isHttps ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(parsed, {
      method: 'GET',
      timeout: timeoutMs,
      headers: { 'user-agent': 'lookout/1.0 exposure-monitor' }
    });
    let body = '';
    req.on('response', (res) => {
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('timeout', () => { req.destroy(new Error('request timed out')); });
    req.on('error', reject);
    req.end();
  });
}

/** Parse a cookie Set-Cookie header into { name, flags: [...] }. */
function parseCookie(raw) {
  const parts = String(raw).split(';').map((s) => s.trim()).filter(Boolean);
  const name = parts[0] ? parts[0].split('=')[0] : '';
  const flags = parts.slice(1).map((s) => s.toLowerCase());
  return { name, flags };
}

/**
 * Check a single URL. Returns an array of findings.
 * @param {{host: string, url: string}} target
 */
export async function checkUrl(target) {
  const { host, url: targetUrl } = target;
  const findings = [];

  let response;
  try {
    response = await fetchUrl(targetUrl);
  } catch (err) {
    // A target that will not load is itself worth knowing about.
    findings.push({
      check: 'unreachable',
      severity: 'high',
      host,
      url: targetUrl,
      title: 'Target is unreachable',
      detail: 'GET ' + targetUrl + ' failed: ' + String((err && err.message) || err)
    });
    return findings;
  }

  const headers = response.headers || {};
  const lower = {};
  Object.keys(headers).forEach((k) => { lower[String(k).toLowerCase()] = headers[k]; });

  // --- TLS certificate expiry (HTTPS only) ---
  if (targetUrl.startsWith('https:')) {
    try {
      const parsed = new URL(targetUrl);
      const cert = await tlsCertificateInfo(parsed.hostname, parsed.port || 443);
      const notAfter = new Date(cert.valid_to);
      const now = new Date();
      const daysRemaining = Math.max(0, Math.round((notAfter - now) / DAYS_MS));
      const issued = new Date(cert.valid_from);
      const subject = cert.subject || '(no subject)';

      if (daysRemaining <= 14) {
        findings.push({
          check: 'tls-cert-expiry',
          severity: daysRemaining <= 7 ? 'critical' : 'high',
          host,
          url: targetUrl,
          title: 'TLS certificate expires in ' + daysRemaining + ' days',
          detail: 'Subject: ' + subject + '. Valid from ' + issued.toISOString() + ' to ' + notAfter.toISOString() + '. Renew before expiry.'
        });
      } else {
        findings.push({
          check: 'tls-cert-expiry',
          severity: 'info',
          host,
          url: targetUrl,
          title: 'TLS certificate valid',
          detail: 'Subject: ' + subject + '. Expires in ' + daysRemaining + ' days (' + notAfter.toISOString() + ').'
        });
      }
    } catch (err) {
      findings.push({
        check: 'tls-cert-info',
        severity: 'medium',
        host,
        url: targetUrl,
        title: 'Could not read TLS certificate',
        detail: targetUrl + ': ' + String((err && err.message) || err)
      });
    }
  }

  // --- Security headers ---
  const hsts = lower['strict-transport-security'];
  if (targetUrl.startsWith('https:') && !hsts) {
    findings.push({
      check: 'missing-hsts',
      severity: 'medium',
      host,
      url: targetUrl,
      title: 'Missing HSTS header',
      detail: 'Strict-Transport-Security is not set, so the browser may still allow plain HTTP connections.'
    });
  }

  const csp = lower['content-security-policy'];
  if (!csp) {
    findings.push({
      check: 'missing-csp',
      severity: 'medium',
      host,
      url: targetUrl,
      title: 'Missing Content-Security-Policy',
      detail: 'No Content-Security-Policy header was returned, leaving the page open to XSS and data-injection attacks.'
    });
  }

  const xfo = lower['x-frame-options'];
  if (!xfo) {
    findings.push({
      check: 'missing-x-frame-options',
      severity: 'low',
      host,
      url: targetUrl,
      title: 'Missing X-Frame-Options',
      detail: 'No X-Frame-Options header, so the page can be embedded in a frame on another site (clickjacking risk).'
    });
  }

  const xcto = lower['x-content-type-options'];
  if (!xcto || String(xcto).toLowerCase() !== 'nosniff') {
    findings.push({
      check: 'missing-x-content-type-options',
      severity: 'low',
      host,
      url: targetUrl,
      title: 'Missing or weak X-Content-Type-Options',
      detail: 'The header is not set to "nosniff", which can let browsers MIME-sniff responses.'
    });
  }

  const rp = lower['referrer-policy'];
  if (!rp) {
    findings.push({
      check: 'missing-referrer-policy',
      severity: 'info',
      host,
      url: targetUrl,
      title: 'Missing Referrer-Policy',
      detail: 'No Referrer-Policy header was returned, so referrer information may leak to third-party sites.'
    });
  }

  // --- Cookie flags ---
  const setCookie = Array.isArray(headers['set-cookie']) ? headers['set-cookie'] : (headers['set-cookie'] ? [headers['set-cookie']] : []);
  for (const raw of setCookie) {
    const cookie = parseCookie(raw);
    if (!cookie.name) continue;
    const flags = cookie.flags;
    const missing = [];
    if (!flags.some((f) => f.startsWith('secure'))) missing.push('Secure');
    if (!flags.some((f) => f.startsWith('httponly'))) missing.push('HttpOnly');
    const sameSite = flags.find((f) => f.startsWith('samesite='));
    if (!sameSite) missing.push('SameSite');
    if (missing.length) {
      findings.push({
        check: 'cookie-flags',
        severity: 'low',
        host,
        url: targetUrl,
        title: 'Cookie missing flags: ' + missing.join(', '),
        detail: 'Cookie "' + cookie.name + '" on ' + targetUrl + ' is missing ' + missing.join(' and ') + '.'
      });
    }
  }

  // --- Server / X-Powered-By version disclosure ---
  const server = lower['server'];
  if (server && /\d/.test(String(server))) {
    findings.push({
      check: 'server-disclosure',
      severity: 'info',
      host,
      url: targetUrl,
      title: 'Server version disclosed',
      detail: 'The Server header reveals "' + String(server) + '", which helps attackers target version-specific exploits.'
    });
  }
  const powered = lower['x-powered-by'];
  if (powered) {
    findings.push({
      check: 'x-powered-by-disclosure',
      severity: 'info',
      host,
      url: targetUrl,
      title: 'X-Powered-By disclosed',
      detail: 'The X-Powered-By header reveals "' + String(powered) + '", which helps attackers fingerprint the stack.'
    });
  }

  // --- Accidental exposure of sensitive paths ---
  const sensitivePaths = ['.git/', '.env', '.env.example', '.env.local', '.htpasswd', 'backup.zip', 'backup.tar.gz', 'config.bak'];
  for (const p of sensitivePaths) {
    try {
      const probe = await fetchUrl(new URL(p, targetUrl).toString(), { timeoutMs: 5000 });
      const bodyLower = String(probe.body || '').toLowerCase();
      const looksSensitive =
        probe.status === 200 &&
        (bodyLower.includes('git') || bodyLower.includes('env') || bodyLower.includes('passwd') || bodyLower.includes('database') ||
         bodyLower.includes('private key') || bodyLower.includes('begin ') || bodyLower.includes('-----'));
      if (looksSensitive) {
        findings.push({
          check: 'exposed-path',
          severity: 'critical',
          host,
          url: new URL(p, targetUrl).toString(),
          title: 'Sensitive path exposed: ' + p,
          detail: 'GET ' + p + ' returned HTTP ' + probe.status + ' with content that looks like a secret or source file.'
        });
      }
    } catch (err) {
      /* path not reachable — that is the good outcome */
    }
  }

  return findings;
}

/** Fetch the TLS peer certificate for a host:port. */
function tlsCertificateInfo(hostname, port) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: hostname, port, rejectUnauthorized: false, servername: hostname }, () => {
      const cert = socket.getPeerCertificate(true);
      socket.destroy();
      resolve(cert);
    });
    socket.on('error', reject);
    socket.setTimeout(8000, () => { socket.destroy(new Error('tls timeout')); });
  });
}
