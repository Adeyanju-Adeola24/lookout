/* =====================================================================
   notify.js — alerts for lookout.

   Two channels:
     * Telegram — one HTTP POST to the Telegram Bot API when a bot token
       and chat id are configured (TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID
       env vars). Silent no-op when neither is set — no AI, no paid
       service, no crash.
     * File alert — appends one JSON line per new finding to
       alerts.jsonl so cron / systemd / log forwarders can consume it.
   ===================================================================== */
import fs from 'node:fs';
import os from 'node:os';
import https from 'node:https';
import path from 'node:path';

const DEFAULT_ALERTS_FILE = path.join(os.homedir(), '.local', 'state', 'lookout', 'alerts.jsonl');

/** Read env, falling back to defaults. */
export function notifyConfig() {
  return {
    botToken: process.env.TELEGRAM_BOT_TOKEN || '',
    chatId: process.env.TELEGRAM_CHAT_ID || '',
    alertsFile: process.env.LOOKOUT_ALERTS_FILE || DEFAULT_ALERTS_FILE
  };
}

/** Send one Telegram message. Resolves { ok, error? }. */
export function telegram(text, { botToken, chatId } = notifyConfig()) {
  if (!botToken || !chatId) {
    return { ok: false, skipped: 'no TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID' };
  }
  return new Promise((resolve) => {
    const body = JSON.stringify({ chat_id: chatId, text, parse_mode: 'Markdown', disable_web_page_preview: true });
    const req = https.request({
      hostname: 'api.telegram.org',
      port: 443,
      path: '/bot' + botToken + '/sendMessage',
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      timeout: 15000
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        try {
          const parsed = JSON.parse(data || '{}');
          resolve({ ok: res.statusCode === 200 && parsed.ok, error: parsed.ok ? undefined : (parsed.description || 'telegram error') });
        } catch (err) {
          resolve({ ok: false, error: 'invalid telegram response (' + res.statusCode + ')' });
        }
      });
    });
    req.on('error', (err) => resolve({ ok: false, error: String(err.message || err) }));
    req.on('timeout', () => { req.destroy(new Error('telegram timeout')); });
    req.write(body);
    req.end();
  });
}

/** Append one JSON line alert. Resolves { ok, error? }. */
export function fileAlert(findingOrFindings, { alertsFile } = notifyConfig()) {
  const entries = Array.isArray(findingOrFindings) ? findingOrFindings : [findingOrFindings];
  const dir = path.dirname(alertsFile);
  try { fs.mkdirSync(dir, { recursive: true }); } catch (err) { /* dir may exist */ }
  let written = 0;
  for (const entry of entries) {
    const line = JSON.stringify({
      at: new Date().toISOString(),
      check: entry.check,
      severity: entry.severity,
      host: entry.host,
      url: entry.url,
      title: entry.title,
      detail: entry.detail
    }) + '\n';
    try {
      fs.appendFileSync(alertsFile, line);
      written += 1;
    } catch (err) {
      return { ok: false, error: String(err.message || err), written };
    }
  }
  return { ok: true, written };
}

/**
 * Alert on new findings from a scan run.
 * @param {{new: object[], resolved: object[]}} diff
 * @param {object} config notifyConfig()
 */
export async function alertOnDiff(diff, config = notifyConfig()) {
  const results = { telegram: { skipped: true }, file: { skipped: true } };

  const newFindings = (diff && diff.new) || [];
  const resolved = (diff && diff.resolved) || [];

  if (newFindings.length) {
    const lines = newFindings.map((f) =>
      `*lookout — new finding* [${f.severity}] ${f.host}\n_${f.title}_\n${f.detail}\n${f.url || ''}`
    ).join('\n---\n');
    results.telegram = await telegram('🔴 *lookout*: ' + newFindings.length + ' new finding' + (newFindings.length === 1 ? '' : 's') + '\n\n' + lines.slice(0, 3500), config);
    results.file = fileAlert(newFindings, config);
  }

  if (resolved.length) {
    results.file = fileAlert(resolved.map((f) => ({ ...f, check: f.check, title: 'RESOLVED: ' + f.title })), config);
  }

  return results;
}
