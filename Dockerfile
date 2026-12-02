# syntax=docker/dockerfile:1.7
# ---------- build the web client ----------
FROM node:24-alpine AS build
WORKDIR /app
# Vite needs WebAssembly SIMD. V8 normally wants SSE4.1 for it; --wasm-simd-ssse3-codegen lets it
# fall back to SSSE3 (older CPUs, some VPS/NAS boxes). The flag is not allowed in NODE_OPTIONS, so
# node runs Vite directly. Fail early with a clear message if even SSSE3 is missing (Proxmox kvm64).
COPY deploy/scripts/check-wasm-simd.cjs /tmp/check-wasm-simd.cjs
RUN node --wasm-simd-ssse3-codegen /tmp/check-wasm-simd.cjs
COPY package.json package-lock.json ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/shared/package.json packages/shared/
COPY apps/server/package.json apps/server/
COPY apps/web/package.json apps/web/
COPY apps/desktop/package.json apps/desktop/
RUN npm ci --workspace @vaulturi/web --workspace @vaulturi/server --include-workspace-root --ignore-scripts
COPY packages packages
COPY apps/web apps/web
ARG GIT_SHA=unknown
ENV GIT_SHA=$GIT_SHA
RUN cd apps/web && node --wasm-simd-ssse3-codegen ../../node_modules/vite/bin/vite.js build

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
    AUTO_SECRETS=true \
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
