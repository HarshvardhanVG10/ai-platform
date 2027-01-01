# syntax=docker/dockerfile:1
# Production image. It starts in PLATFORM_ENV=production, so it REFUSES to run until TLS (or a TLS-terminating proxy),
# PLATFORM_MASTER_KEY and ADMIN_PASSWORD are supplied. See docs/OPERATIONS.md.

FROM node:26-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts

FROM node:26-slim
ENV NODE_ENV=production PLATFORM_ENV=production HOST=0.0.0.0 PORT=3000 DB_FILE=/data/platform.db
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js ./
COPY src ./src
COPY public ./public
COPY scripts ./scripts
# Runs as the unprivileged "node" user; the only writable location is /data (mount a volume there).
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["node", "scripts/healthcheck.mjs"]
CMD ["node", "--no-warnings", "server.js"]
