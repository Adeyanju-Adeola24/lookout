# lookout

Continuous exposure monitor for small estates: asset inventory, exposure
checks and differential alerting for authorised targets.

Run scans against servers you own, track findings over time, and get
alerted when something changes — TLS certificate expiry, missing security
headers, exposed paths, version disclosures and more.

## Features

- **Asset inventory** — list the hosts and URLs you own
- **Authorisation gate** — only targets marked `authorized: true` are ever scanned
- **Exposure checks** — TLS cert expiry, HSTS, CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, cookie flags, server header
  disclosure, exposed paths (`.git/`, `.env`, etc.)
- **Differential alerting** — each scan produces a diff: new, open and
  resolved findings. Alert via Telegram or JSON file.
- **HTTP API** — `GET /health`, `/assets`, `/scans`, `/findings`,
  `/api-surface`; `POST /scans` to run a scan now
- **CLI** — `lookout scan`, `lookout findings`, `lookout assets`,
  `lookout serve`, `lookout --help`
- **Zero npm dependencies** — Node built-ins only

## Install

```bash
git clone https://github.com/Adeyanju-Adeola24/lookout.git
cd lookout
npm install
```

## Quick start

```bash
# Edit config/assets.json with your authorised targets
# Then run a scan:
npm run scan

# Or start the HTTP API:
npm run serve

# Then visit http://127.0.0.1:4123/health
```

## Config

Edit `config/assets.json`. Each target needs:

```json
{
  "name": "my-site",
  "hosts": ["example.com"],
  "urls": ["https://example.com/"],
  "authorized": true
}
```

Only targets with `"authorized": true` are scanned. Anything else is
refused.

## Tests

```bash
npm test
```

All 8 test suites must pass before shipping.

## License

MIT
