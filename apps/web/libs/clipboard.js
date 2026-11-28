// Clipboard with auto-clear. In the Electron app the main process does the clearing (works even when
// the window is unfocused); in browsers we clear on a timer, best effort.
let timer = null;

export async function copyText(text, { clearAfterSec = 30, sensitive = true } = {}) {
  const desktop = window.vaulturiDesktop;
  if (desktop?.copySecret) {
    await desktop.copySecret(String(text), sensitive ? clearAfterSec : 0);
    return;
  }
  await navigator.clipboard.writeText(String(text));
  if (!sensitive || !clearAfterSec) return;
  clearTimeout(timer);
  timer = setTimeout(async () => {
    try {
      // Only clear if it still holds our value (needs clipboard-read; falls back to blind clear).
      const cur = await navigator.clipboard.readText().catch(() => null);
      if (cur === null || cur === String(text)) await navigator.clipboard.writeText('');
    } catch {
      /* page not focused: browsers refuse clipboard writes, nothing more we can do */
    }
  }, clearAfterSec * 1000);
}
