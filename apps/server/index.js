// Entry point: load config, build the app, attach the WebSocket hub, listen. Logic lives in /libs,
// /functions and /routes.
import http from 'node:http';
import { loadConfig } from './libs/config.js';
import { createContext, createApp } from './libs/app.js';
import { attachWebSocket } from './libs/ws.js';

const cfg = loadConfig();
const ctx = await createContext(cfg);
for (const w of cfg.warnings) ctx.log.warn(w);
if (cfg.envFile) ctx.log.info({ envFile: cfg.envFile }, 'loaded env file');

const app = createApp(ctx);
const server = http.createServer(app);
server.headersTimeout = 20_000;
server.requestTimeout = 30_000;
const hub = attachWebSocket(server, ctx);

server.listen(cfg.port, cfg.host, () => {
  ctx.log.info({ url: `http://${cfg.host}:${cfg.port}`, publicOrigin: cfg.publicOrigin, app: cfg.appName }, 'server listening');
});

function shutdown(sig) {
  ctx.log.info({ sig }, 'shutting down');
  hub.close();
  server.close(() => {
    ctx.db.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
