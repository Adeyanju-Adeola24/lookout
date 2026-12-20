/* =====================================================================
   fingerprint.js — turning a pile of findings into a diff.

   A finding gets a stable id made from what it *is*, not from the
   detail text: source, check, host and url. That matters — "certificate
   expires in 12 days" changes every day, and a fingerprint that moved
   would turn one finding into a new one every morning.

   The diff compares what was open before with what was seen now:
     new       seen now, never seen before
     open      seen now, seen before
     resolved  seen before, gone now
   ===================================================================== */
import crypto from 'node:crypto';

/**
 * A stable id for a finding.
 * @param {{source?: string, check?: string, checkName?: string, host?: string, url?: string}} finding
 * @returns {string}
 */
export function fingerprint(finding) {
  const material = [
    String(finding.source || 'lookout'),
    String(finding.check || finding.checkName || 'unknown'),
    String(finding.host || '').toLowerCase(),
    String(finding.url || '')
  ].join('|');
  return crypto.createHash('sha256').update(material).digest('hex').slice(0, 16);
}

/**
 * Give every finding in a list its fingerprint.
 * @param {object[]} findings
 */
export function withFingerprints(findings) {
  return findings.map((finding) => ({ ...finding, id: fingerprint(finding) }));
}

/**
 * Diff the findings that were open against the findings seen now.
 * @param {Map<string, object>|object[]} previous open findings
 * @param {object[]} current findings seen now
 * @returns {{new: object[], open: object[], resolved: object[]}}
 */
export function diffFindings(previous, current) {
  const before = previous instanceof Map ? previous : new Map(Object.entries(previous || {}));
  const now = withFingerprints(current || []);

  const fresh = [];
  const still = [];

  now.forEach((finding) => {
    if (before.has(finding.id)) still.push(finding);
    else fresh.push(finding);
  });

  const currentIds = new Set(now.map((finding) => finding.id));
  const resolved = [];
  before.forEach((finding, id) => {
    if (!currentIds.has(id)) resolved.push({ ...finding, id });
  });

  return { new: fresh, open: still, resolved };
}
