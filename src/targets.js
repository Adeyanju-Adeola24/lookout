/* =====================================================================
   targets.js — the authorisation registry.

   lookout only ever scans what is written down here, and only when the
   entry says in plain text that the owner is authorised to test it.
   An entry without `authorized: true` is refused, and so is an entry
   whose authorisation has expired.

   That rule is the whole safety model: no target, no scan.
   ===================================================================== */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Where the config lives by default. */
export function defaultConfigPath() {
  if (process.env.LOOKOUT_CONFIG) return process.env.LOOKOUT_CONFIG;
  const home = path.join(os.homedir(), '.config', 'lookout', 'lookout.json');
  const local = path.join(process.cwd(), 'config', 'assets.json');
  try {
    if (fs.existsSync(local)) return local;
  } catch (err) { /* ignore */ }
  return home;
}

/** @param {string} file */
export function loadConfig(file = defaultConfigPath()) {
  const raw = fs.readFileSync(file, 'utf8');
  return JSON.parse(raw);
}

/**
 * Check a config against the authorisation rules.
 * @param {object} config
 * @param {Date} [now]
 * @returns {{ok: boolean, errors: string[], targets: object[]}}
 */
export function validateConfig(config, now = new Date()) {
  const errors = [];
  const targets = [];

  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    return { ok: false, errors: ['the config is not an object'], targets: [] };
  }

  const list = Array.isArray(config.targets) ? config.targets : [];
  if (!list.length) errors.push('the config lists no targets');

  list.forEach((entry, index) => {
    const label = 'target #' + (index + 1) + (entry && entry.name ? ' (' + entry.name + ')' : '');
    if (!entry || typeof entry !== 'object') {
      errors.push(label + ' is not an object');
      return;
    }
    const name = String(entry.name || '').trim();
    if (!name) {
      errors.push(label + ' has no name');
      return;
    }

    const hosts = normaliseHosts(entry);
    const urls = normaliseUrls(entry);
    if (!hosts.length && !urls.length) {
      errors.push(label + ' has no hosts or urls');
      return;
    }

    if (entry.authorized !== true) {
      errors.push(label + ' is not marked authorized — refusing to scan it');
      return;
    }

    if (entry.authorizationExpires) {
      const expiry = new Date(entry.authorizationExpires);
      if (Number.isNaN(expiry.getTime())) {
        errors.push(label + ' has an unreadable authorizationExpires date');
        return;
      }
      if (expiry.getTime() < now.getTime()) {
        errors.push(label + ' authorisation expired on ' + entry.authorizationExpires);
        return;
      }
    }

    targets.push({
      name,
      hosts,
      urls,
      severity: String(entry.severity || 'low,medium,high,critical'),
      notes: String(entry.notes || ''),
      authorized: true,
      authorizationExpires: entry.authorizationExpires || null
    });
  });

  return { ok: errors.length === 0, errors, targets };
}

/**
 * Throw unless the target is authorised and in date.
 * @param {object} target
 * @param {Date} [now]
 */
export function assertAuthorized(target, now = new Date()) {
  if (!target || target.authorized !== true) {
    throw new Error('refusing to scan "' + ((target && target.name) || 'unknown') + '": not authorised');
  }
  if (target.authorizationExpires) {
    const expiry = new Date(target.authorizationExpires);
    if (Number.isNaN(expiry.getTime()) || expiry.getTime() < now.getTime()) {
      throw new Error('refusing to scan "' + target.name + '": authorisation expired');
    }
  }
  return true;
}

/** Every host a target covers. @param {object} target */
export function hostsFor(target) {
  const hosts = new Set();
  (target.hosts || []).forEach((host) => hosts.add(String(host).toLowerCase()));
  (target.urls || []).forEach((url) => {
    const host = hostFromUrl(url);
    if (host) hosts.add(host);
  });
  return Array.from(hosts);
}

/** Every URL a target covers. @param {object} target */
export function urlsFor(target) {
  const urls = new Set();
  (target.urls || []).forEach((url) => urls.add(String(url)));
  (target.hosts || []).forEach((host) => {
    urls.add('https://' + host + '/');
    urls.add('http://' + host + '/');
  });
  return Array.from(urls);
}

/** The host of a URL, or null. @param {string} url */
export function hostFromUrl(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (err) {
    return null;
  }
}

/**
 * Is a URL inside the allowed set? Used to stop a scan from walking
 * off the authorised estate.
 * @param {string} url
 * @param {string[]} hosts
 */
export function urlAllowed(url, hosts) {
  const host = hostFromUrl(url);
  if (!host) return false;
  const parsed = new URL(url);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  return hosts.some((allowed) => host === allowed || host.endsWith('.' + allowed));
}

function normaliseHosts(entry) {
  const raw = Array.isArray(entry.hosts) ? entry.hosts : [];
  const hosts = [];
  raw.forEach((value) => {
    const host = String(value).trim().toLowerCase();
    if (!host) return;
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) hosts.push(host);
  });
  return Array.from(new Set(hosts));
}

function normaliseUrls(entry) {
  const raw = Array.isArray(entry.urls) ? entry.urls : [];
  const urls = [];
  raw.forEach((value) => {
    const text = String(value).trim();
    if (!text) return;
    try {
      const parsed = new URL(text);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
      urls.push(parsed.toString());
    } catch (err) {
      /* not a URL */
    }
  });
  return Array.from(new Set(urls));
}
