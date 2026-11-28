// WebSocket client for Clip Relay + live sync hints. Reconnects with backoff while unlocked.
export function connectSocket(getToken, onMessage) {
  let ws = null;
  let closed = false;
  let attempt = 0;
  let timer = null;

  const open = () => {
    if (closed) return;
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    ws = new WebSocket(`${proto}://${location.host}/ws`);
    ws.onopen = () => {
      attempt = 0;
      ws.send(JSON.stringify({ type: 'auth', token: getToken() }));
    };
    ws.onmessage = (e) => {
      try {
        onMessage(JSON.parse(e.data));
      } catch {
        /* ignore malformed */
      }
    };
    ws.onclose = (e) => {
      if (closed) return;
      if (e.code === 4003) return onMessage({ type: 'lock', reason: 'session_revoked' });
      attempt += 1;
      timer = setTimeout(open, Math.min(30_000, 1000 * 2 ** attempt));
    };
  };
  open();

  return {
    send: (msg) => ws?.readyState === WebSocket.OPEN && ws.send(JSON.stringify(msg)),
    close: () => {
      closed = true;
      clearTimeout(timer);
      ws?.close();
    },
  };
}
