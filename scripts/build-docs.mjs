#!/usr/bin/env node
/* =====================================================================
   build-docs.mjs — generate docs/index.html for lookout.
   ===================================================================== */
import fs from 'node:fs';
import path from 'node:path';

const OUT = path.join(process.cwd(), 'docs', 'index.html');
fs.mkdirSync(path.dirname(OUT), { recursive: true });

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>lookout — Exposure Monitor</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0;
         background: #0b1220; color: #e8eefc; }
  header { background: linear-gradient(180deg,#0e1626,#0b1220);
           border-bottom: 1px solid #26334d; padding: 16px 24px;
           position: sticky; top: 0; z-index: 20; }
  h1 { margin: 0; font-size: 20px; letter-spacing: 0.2px; }
  h1 span { color: #3ddc97; }
  .container { max-width: 900px; margin: 24px auto; padding: 0 16px; }
  .card { background: #131c2e; border: 1px solid #26334d;
          border-radius: 14px; padding: 20px; margin-bottom: 16px; }
  h2 { font-size: 16px; margin-top: 0; color: #93a3c2;
       text-transform: uppercase; letter-spacing: 0.6px; }
  code { background: #182338; border: 1px solid #26334d;
         border-radius: 6px; padding: 2px 8px; font-family: ui-monospace, monospace; }
  pre { background: #0b1220; border: 1px solid #26334d; border-radius: 10px;
        padding: 16px; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #26334d; }
  th { color: #93a3c2; font-size: 13px; }
  tr:nth-child(even) td { background: #182338; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px;
           font-size: 12px; font-weight: 700; }
  .badge.info { background: #14263f; color: #5aa9ff; }
  .badge.low { background: #10301f; color: #3ddc97; }
  .badge.medium { background: #3a2a12; color: #ffc857; }
  .badge.high { background: #34151b; color: #ff6b6b; }
  .badge.critical { background: #5a0f0f; color: #ff6b6b; }
  .mono { font-family: ui-monospace, monospace; font-size: 13px; }
  .example { background: #182338; border: 1px solid #26334d; border-radius: 10px;
             padding: 16px; margin: 12px 0; }
</style>
</head>
<body>
  <header>
    <div style="max-width:900px;margin:0 auto;padding:0 16px">
      <h1>lookout <span>— Continuous Exposure Monitor</span></h1>
    </div>
  </header>

  <div class="container">
    <div class="card">
      <h2>About</h2>
      <p>lookout watches servers you own and alerts you when something
         changes — TLS certificate expiry, missing security headers,
         exposed paths, version disclosures and more.</p>
      <p>Zero dependencies — Node built-ins only. Authorisation gate
         ensures only targets listed in <code>config/assets.json</code>
         with <code>authorized: true</code> are ever scanned.</p>
    </div>

    <div class="card">
      <h2>Endpoints</h2>
      <table>
        <thead><tr><th style="width:20%">Method</th><th style="width:30%">Path</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><span class="badge info">GET</span></td>
              <td><code>/health</code></td>
              <td>Service health, open findings count, severity breakdown</td></tr>
          <tr><td><span class="badge info">GET</span></td>
              <td><code>/assets</code></td>
              <td>List discovered assets (optionally ?target=)</td></tr>
          <tr><td><span class="badge info">GET</span></td>
              <td><code>/scans</code></td>
              <td>List recent scan runs (optionally ?limit=)</td></tr>
          <tr><td><span class="badge info">GET</span></td>
              <td><code>/findings</code></td>
              <td>List findings (?state=open\|resolved, ?target=, ?severity=)</td></tr>
          <tr><td><span class="badge info">POST</span></td>
              <td><code>/scans</code></td>
              <td>Run a scan now (body: { "target": "name" })</td></tr>
          <tr><td><span class="badge info">GET</span></td>
              <td><code>/api-surface</code></td>
              <td>Discovered endpoints and server headers per host</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Checks</h2>
      <table>
        <thead><tr><th style="width:25%">Check</th><th style="width:12%">Severity</th><th>What it detects</th></tr></thead>
        <tbody>
          <tr><td><code>tls-cert-expiry</code></td>
              <td><span class="badge high">high</span></td>
              <td>TLS certificate expires in 14 days or fewer</td></tr>
          <tr><td><code>missing-hsts</code></td>
              <td><span class="badge medium">medium</span></td>
              <td>Strict-Transport-Security header not set</td></tr>
          <tr><td><code>missing-csp</code></td>
              <td><span class="badge medium">medium</span></td>
              <td>Content-Security-Policy header not set</td></tr>
          <tr><td><code>missing-x-frame-options</code></td>
              <td><span class="badge low">low</span></td>
              <td>X-Frame-Options header not set</td></tr>
          <tr><td><code>missing-x-content-type-options</code></td>
              <td><span class="badge low">low</span></td>
              <td>X-Content-Type-Options not set to nosniff</td></tr>
          <tr><td><code>missing-referrer-policy</code></td>
              <td><span class="badge info">info</span></td>
              <td>Referrer-Policy header not set</td></tr>
          <tr><td><code>cookie-flags</code></td>
              <td><span class="badge low">low</span></td>
              <td>Cookie missing Secure, HttpOnly or SameSite flags</td></tr>
          <tr><td><code>server-disclosure</code></td>
              <td><span class="badge info">info</span></td>
              <td>Server header reveals version number</td></tr>
          <tr><td><code>x-powered-by-disclosure</code></td>
              <td><span class="badge info">info</span></td>
              <td>X-Powered-By header reveals stack</td></tr>
          <tr><td><code>exposed-path</code></td>
              <td><span class="badge critical">critical</span></td>
              <td>Sensitive path accessible (.git/, .env, etc.)</td></tr>
          <tr><td><code>unreachable</code></td>
              <td><span class="badge high">high</span></td>
              <td>Target URL will not load</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>CLI</h2>
      <div class="example">
<div class="mono">$ lookout scan
scan complete: 3 new finding(s)
$ lookout findings --state open
3 finding(s) (open)
  [high] tls-cert-expiry — TLS certificate expires in 12 days (example.com)
  [medium] missing-csp — Missing Content-Security-Policy (example.com)
  [low] cookie-flags — Cookie missing flags: Secure, HttpOnly (example.com)
$ lookout assets
5 asset(s)
  example.com https://example.com/ HTTP 200 (checks)
$ lookout serve --port 4123
lookout API listening on 127.0.0.1:4123 (1 target)</div>
      <p>Exit codes: <code>0</code> clean, <code>1</code> new findings,
         <code>2</code> usage or config error.</p>
    </div>

    <div class="card">
      <h2>Config</h2>
      <div class="example">
<div class="mono">{
  "targets": [
    {
      "name": "my-site",
      "hosts": ["example.com"],
      "urls": ["https://example.com/"],
      "authorized": true
    }
  ]
}</div>
      <p>Only targets with <code>"authorized": true</code> are scanned.
         Paths outside the authorised hosts are refused.</p>
    </div>
  </div>
</body>
</html>
`;

fs.writeFileSync(OUT, html);
console.log(`docs written: ${OUT}`);
