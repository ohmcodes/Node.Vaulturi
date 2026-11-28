import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const API = process.env.VAULTURI_API || 'http://127.0.0.1:3016';

export default defineConfig({
  plugins: [react()],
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
