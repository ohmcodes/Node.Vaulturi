// Breached-password check (Have I Been Pwned "range" API, k-anonymity).
// The browser hashes each password with SHA-1 and sends only the first 5 hex characters here, in a
// POST body (never a URL, so reverse-proxy logs never see them), shuffled and mixed with random
// decoy prefixes. The server forwards each prefix and returns every matching suffix. Neither this server nor HIBP ever
// sees a password or a full hash. Proxying keeps the web app's CSP closed to third-party hosts.
// Prefixes are never logged. Disable with BREACH_CHECK=false.
import { HttpError } from '../libs/errors.js';

const API = 'https://api.pwnedpasswords.com/range/';

async function breachRange(ctx, prefix) {
  if (!ctx.cfg.breachCheck) throw new HttpError(404, 'breach_check_disabled', 'The breach check is turned off on this server.');
  const doFetch = ctx.fetch || globalThis.fetch;
  let text;
  try {
    const res = await doFetch(API + prefix.toUpperCase(), {
      headers: { 'Add-Padding': 'true', 'User-Agent': 'Vaulturi-self-hosted' },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(String(res.status));
    text = await res.text();
  } catch {
    throw new HttpError(502, 'breach_check_unavailable', 'Could not reach the breach database. Try again later.');
  }
  const matches = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^([0-9A-F]{35}):(\d+)$/.exec(line.trim());
    if (m && m[2] !== '0') matches.push([m[1], Number(m[2])]); // count 0 = padding
  }
  return { matches };
}

/** Several prefixes, 4 upstream requests at a time. @returns {{ results: Record<string, Array<[string, number]>> }} */
export async function breachRanges(ctx, prefixes) {
  if (!ctx.cfg.breachCheck) throw new HttpError(404, 'breach_check_disabled', 'The breach check is turned off on this server.');
  const queue = [...new Set(prefixes.map((p) => p.toUpperCase()))];
  const results = {};
  const worker = async () => {
    while (queue.length) {
      const p = queue.pop();
      results[p] = (await breachRange(ctx, p)).matches;
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  return { results };
}
