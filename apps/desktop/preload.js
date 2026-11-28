// Sandboxed preload: exposes a tiny, explicit API. No Node APIs reach the page.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('vaulturiDesktop', {
  platform: 'windows',
  copySecret: (text, clearAfterSec) => ipcRenderer.invoke('clip:copySecret', String(text), Number(clearAfterSec) || 0),
  onLockRequest: (cb) => {
    const h = () => cb();
    ipcRenderer.on('vault:lock', h);
    return () => ipcRenderer.removeListener('vault:lock', h);
  },
  readOtp: () => ipcRenderer.invoke('clip:readOtp'),
  getConfig: () => ipcRenderer.invoke('config:get'),
  setServerUrl: (url) => ipcRenderer.invoke('config:set', String(url)),
});
