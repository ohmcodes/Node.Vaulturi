// Clipboard with auto-clear. In the Electron app the main process does the clearing (works even when
// the window is unfocused); in browsers we clear on a timer, best effort.
let timer = null;

export async function copyText(text, { clearAfterSec = 30, sensitive = true } = {}) {
  const desktop = window.vaulturiDesktop;
  if (desktop?.copySecret) {
    await desktop.copySecret(String(text), sensitive ? clearAfterSec : 0);
    return;
  }
  try {
    if (!navigator.clipboard) throw new Error('no async clipboard');
    await navigator.clipboard.writeText(String(text));
  } catch (e) {
    // Fallback for non-secure origins (http://LAN-IP) and embedded browsers that deny the
    // Clipboard API: a short-lived off-screen textarea + execCommand('copy') inside the click.
    if (!legacyCopy(String(text))) throw e;
  }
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

function legacyCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;top:0;left:-9999px;opacity:0';
  document.body.appendChild(ta);
  const prev = document.activeElement;
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  ta.value = '';
  ta.remove();
  prev?.focus?.();
  return ok;
}
