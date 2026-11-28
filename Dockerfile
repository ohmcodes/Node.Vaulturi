# syntax=docker/dockerfile:1.7
# ---------- build the web client ----------
FROM node:24-alpine AS build
WORKDIR /app
# Vite needs WebAssembly SIMD (SSE4.1 on x86). Fail early with a clear message on CPUs without it.
COPY deploy/scripts/check-wasm-simd.cjs /tmp/check-wasm-simd.cjs
RUN node /tmp/check-wasm-simd.cjs
COPY package.json package-lock.json ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/shared/package.json packages/shared/
COPY apps/server/package.json apps/server/
COPY apps/web/package.json apps/web/
COPY apps/desktop/package.json apps/desktop/
RUN npm ci --workspace @vaulturi/web --workspace @vaulturi/server --include-workspace-root --ignore-scripts
COPY packages packages
COPY apps/web apps/web
RUN npm run build -w @vaulturi/web

# ---------- production dependencies only ----------
FROM node:24-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/shared/package.json packages/shared/
COPY apps/server/package.json apps/server/
COPY apps/web/package.json apps/web/
COPY apps/desktop/package.json apps/desktop/
RUN npm ci --omit=dev --workspace @vaulturi/server --ignore-scripts && npm cache clean --force

# ---------- runtime ----------
FROM node:24-alpine
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3016 \
    DATA_DIR=/var/lib/vaulturi \
    WEB_DIST=/app/apps/web/dist
WORKDIR /app
COPY --from=deps /app/node_modules node_modules
COPY packages packages
COPY apps/server apps/server
COPY --from=build /app/apps/web/dist apps/web/dist
COPY package.json ./
RUN rm -rf apps/server/test && mkdir -p /var/lib/vaulturi && chown node:node /var/lib/vaulturi
USER node
VOLUME ["/var/lib/vaulturi"]
EXPOSE 3016
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3016/api/health || exit 1
CMD ["node", "apps/server/index.js"]
