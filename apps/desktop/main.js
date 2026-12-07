// Vaulturi desktop: a hardened Electron shell that loads YOUR self-hosted vault over HTTPS.
// All crypto runs in the page exactly like the web app; this shell adds OS-level protections:
//  - strict sandbox, no Node in the renderer, navigation locked to the vault origin
//  - window content protection (screenshots / screen sharing show a black window on Windows)
//  - clipboard auto-clear handled by the main process (works when unfocused)
//  - auto-lock when Windows locks, sleeps, or the window is hidden for too long
const { app, BrowserWindow, ipcMain, clipboard, powerMonitor, shell, session, Menu, globalShortcut, dialog } = require('electron');
const path = require('node:path');
const { loadConfig, saveConfig, validateServerUrl } = require('./libs/config');

const PARTITION = 'persist:vaulturi';
let win = null;
let clipTimer = null;
let lastCopied = null;

if (!app.requestSingleInstanceLock()) app.quit();

function vaultOrigin() {
  const cfg = loadConfig(app);
  return cfg.serverUrl ? new URL(cfg.serverUrl).origin : null;
}

function hardenSession(ses) {
  // Deny every permission (camera, mic, notifications, geolocation...) except clipboard writes.
  ses.setPermissionRequestHandler((_wc, permission, cb) => cb(permission === 'clipboard-sanitized-write'));
  ses.setPermissionCheckHandler((_wc, permission) => permission === 'clipboard-sanitized-write');
  // Only allow saving files the vault page generated itself (Emergency Kit, recovery codes,
  // encrypted backup), always through a Save dialog. Everything else is blocked.
  ses.on('will-download', (e, item) => {
    const origin = vaultOrigin();
    if (!origin || !item.getURL().startsWith(`blob:${origin}/`)) {
      e.preventDefault();
      return;
    }
    item.setSaveDialogOptions({ title: 'Save file', defaultPath: item.getFilename() });
  });
}

function createWindow() {
  win = new BrowserWindow({
    width: 1200,
    height: 800,
    minWidth: 380,
    minHeight: 560,
    backgroundColor: '#0b1120',
    title: 'Vaulturi',
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      partition: PARTITION,
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      spellcheck: false,
      devTools: !app.isPackaged,
      webviewTag: false,
    },
  });
  win.setContentProtection(true);
  win.once('ready-to-show', () => win.show());

  const wc = win.webContents;
  // Lock navigation to the vault origin (or the local setup screen).
  wc.on('will-navigate', (e, url) => {
    const origin = vaultOrigin();
    if (url.startsWith('file://') && url.includes('screens/setup.html')) return;
    if (!origin || new URL(url).origin !== origin) e.preventDefault();
  });
  wc.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  wc.on('will-attach-webview', (e) => e.preventDefault());

  // Only reached when the app was never cached (it opens from its own cache once it has loaded online).
  wc.on('did-fail-load', async (_e, code, description, _url, isMainFrame) => {
    if (!isMainFrame || code === -3) return; // -3: navigation aborted
    win.show();
    const { response } = await dialog.showMessageBox(win, {
      type: 'warning',
      message: 'Cannot reach your vault server.',
      detail: `${description}. Open Vaulturi once while the server is reachable and sign in, then it also works during outages.`,
      buttons: ['Retry', 'Change server', 'Quit'],
    });
    if (response === 2) return app.quit();
    if (response === 1) saveConfig(app, { serverUrl: '' });
    loadVaultOrSetup();
  });

  loadVaultOrSetup();

  // Lock when hidden (minimized / tray) for longer than 10 minutes.
  let hiddenAt = 0;
  win.on('minimize', () => (hiddenAt = Date.now()));
  win.on('restore', () => {
    if (hiddenAt && Date.now() - hiddenAt > 10 * 60_000) wc.send('vault:lock');
    hiddenAt = 0;
  });
}

function loadVaultOrSetup() {
  const cfg = loadConfig(app);
  if (cfg.serverUrl) win.loadURL(cfg.serverUrl);
  else win.loadFile(path.join(__dirname, 'screens', 'setup.html'));
}

// ---------- IPC (renderer -> main). Every handler validates its sender. ----------
function fromVault(e) {
  const origin = vaultOrigin();
  try {
    return origin && new URL(e.senderFrame.url).origin === origin;
  } catch {
    return false;
  }
}
function fromSetup(e) {
  return e.senderFrame.url.startsWith('file://') && e.senderFrame.url.includes('screens/setup.html');
}

ipcMain.handle('clip:copySecret', (e, text, clearAfterSec) => {
  if (!fromVault(e) || typeof text !== 'string' || text.length > 65536) return false;
  clipboard.writeText(text);
  lastCopied = text;
  clearTimeout(clipTimer);
  const sec = Number(clearAfterSec);
  if (sec > 0) {
    clipTimer = setTimeout(() => {
      if (clipboard.readText() === lastCopied) clipboard.clear();
      lastCopied = null;
    }, Math.min(sec, 600) * 1000);
  }
  return true;
});

// 2FA auto-paste. The page has no clipboard-read permission; this returns the clipboard only when
// it is exactly a 6-digit code, so the vault page can never read anything else from it.
let lastOtpRead = 0;
ipcMain.handle('clip:readOtp', (e) => {
  if (!fromVault(e)) return null;
  // At most one read every 2 s: enough for focusing a 2FA field, useless for polling the clipboard.
  if (Date.now() - lastOtpRead < 2000) return null;
  lastOtpRead = Date.now();
  const t = clipboard.readText().replace(/[\s-]/g, '');
  return /^\d{6}$/.test(t) ? t : null;
});

ipcMain.handle('config:get', (e) => (fromSetup(e) ? loadConfig(app) : null));
ipcMain.handle('config:set', (e, serverUrl) => {
  if (!fromSetup(e)) return { ok: false, error: 'forbidden' };
  const v = validateServerUrl(serverUrl);
  if (!v.ok) return v;
  saveConfig(app, { serverUrl: v.url });
  setImmediate(loadVaultOrSetup);
  return { ok: true };
});

// ---------- lifecycle ----------
function lockAll() {
  BrowserWindow.getAllWindows().forEach((w) => w.webContents.send('vault:lock'));
}

app.on('second-instance', () => {
  if (win) {
    if (win.isMinimized()) win.restore();
    win.focus();
  }
});

app.on('web-contents-created', (_e, contents) => {
  contents.on('will-attach-webview', (ev) => ev.preventDefault());
});

// Reject invalid TLS certificates (default), but say why.
app.on('certificate-error', (e, _wc, url, error, _cert, cb) => {
  cb(false);
  dialog.showErrorBox('Insecure connection blocked', `The certificate for ${new URL(url).host} is not valid (${error}).`);
});

app.whenReady().then(() => {
  hardenSession(session.fromPartition(PARTITION));
  Menu.setApplicationMenu(
    Menu.buildFromTemplate([
      {
        label: 'Vault',
        submenu: [
          { label: 'Lock now', accelerator: 'CmdOrCtrl+L', click: lockAll },
          { label: 'Change server...', click: () => { saveConfig(app, { serverUrl: '' }); loadVaultOrSetup(); } },
          { type: 'separator' },
          { role: 'quit' },
        ],
      },
      { label: 'Edit', submenu: [{ role: 'undo' }, { role: 'redo' }, { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }] },
      { label: 'View', submenu: [{ role: 'reload' }, { role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' }, ...(app.isPackaged ? [] : [{ role: 'toggleDevTools' }])] },
    ]),
  );
  createWindow();

  powerMonitor.on('lock-screen', lockAll);
  powerMonitor.on('suspend', lockAll);
  globalShortcut.register('CommandOrControl+Shift+Alt+V', () => {
    if (!win) return;
    if (win.isMinimized()) win.restore();
    win.show();
    win.focus();
  });
});

app.on('will-quit', () => {
  globalShortcut.unregisterAll();
  // Do not leave a secret on the clipboard when quitting.
  if (lastCopied && clipboard.readText() === lastCopied) clipboard.clear();
});
app.on('window-all-closed', () => app.quit());
