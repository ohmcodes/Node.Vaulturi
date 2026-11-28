// Single place to rename the product. Server reads APP_NAME from env and falls back to this.
export const APP_NAME = 'Vaulturi';
export const API_VERSION = 1;

export const LIMITS = Object.freeze({
  maxItemBytes: 256 * 1024, // ciphertext size per item part
  maxItems: 20000,
  maxSettingsBytes: 128 * 1024,
  maxClipBytes: 16 * 1024,
  clipTtlMs: 60_000,
});

export const CLIENT_DEFAULTS = Object.freeze({
  autoLockMinutes: 5,
  clipboardClearSeconds: 30,
});
