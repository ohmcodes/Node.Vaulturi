// Policy for the optional offline copy, shared by the desktop (web) and phone clients so both expire,
// lock out and judge "server is down" the same way. Pure functions: storage and crypto stay per client.

export const OFFLINE_DAY_CHOICES = [1, 3, 7, 14, 30];
export const OFFLINE_DEFAULT_PREFS = { enabled: true, maxAgeDays: 7, allowReveal: true };
export const OFFLINE_MAX_FAILS = 10;
const FREE_FAILS = 5;

/** The user's choice, capped by the server's policy (0 = offline copies are off). */
export const offlineDays = (prefs, serverMaxDays) => Math.max(0, Math.min(prefs.maxAgeDays, serverMaxDays ?? 7));

export function offlineIsFresh(cache, prefs, now = Date.now()) {
  const days = offlineDays(prefs, cache?.offlineMaxDays);
  return !!cache && days > 0 && now - cache.savedAt <= days * 86_400_000;
}

/** State after one more wrong password: no delay for 5, then 1, 2, 4... minutes (max 30), 10 wipes. */
export function offlineAfterFail(fails, now = Date.now()) {
  const n = (fails?.n || 0) + 1;
  if (n >= OFFLINE_MAX_FAILS) return { n, wipe: true, until: 0 };
  return { n, wipe: false, until: n >= FREE_FAILS ? now + Math.min(2 ** (n - FREE_FAILS) * 60_000, 30 * 60_000) : 0 };
}

/**
 * True when an error means "the vault server could not answer" (no internet, wrong IP, timeout, or a
 * proxy/tunnel error such as 502 or 521). Such an error must never end a session or delete the copy.
 */
export function isServerDown(e) {
  if (!e) return false;
  if (e.status) return e.status >= 500;
  return e.name === 'AbortError' || e.name === 'TimeoutError' || e.name === 'TypeError' || /network|timed? ?out|failed to fetch/i.test(String(e.message));
}
