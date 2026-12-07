import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { execSync } from 'node:child_process';
import swPlugin from './libs/swPlugin.js';

const API = process.env.VAULTURI_API || 'http://127.0.0.1:3016';

// Build id shown in Settings, so you can tell which version a server is running.
// Docker/CI pass GIT_SHA; a local build asks git; otherwise "dev".
function buildId() {
  if (process.env.GIT_SHA && process.env.GIT_SHA !== 'unknown') return process.env.GIT_SHA.slice(0, 7);
  try {
    return execSync('git rev-parse --short HEAD', { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
  } catch {
    return 'dev';
  }
}

export default defineConfig({
  plugins: [react(), swPlugin()],
  define: { __BUILD__: JSON.stringify(buildId()) },
  server: {
    port: 5173,
    proxy: {
      '/api': { target: API, changeOrigin: false },
      '/ws': { target: API.replace(/^http/, 'ws'), ws: true },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false, // do not ship source maps of crypto code paths to production
    target: 'es2022',
  },
  worker: { format: 'es' },
  optimizeDeps: { exclude: ['hash-wasm'] },
});
