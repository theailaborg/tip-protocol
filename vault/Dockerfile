# TIP Vault services (gateway, audit service, key log, witness). One image, the command
# picks the role. Runs as a non-root user with a read-only root filesystem in Compose.
# Never run on the same machine as a TIP validator (measured: +11% slowest-round gap).
ARG NODE_IMAGE=node:20-alpine
FROM ${NODE_IMAGE}
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev --no-audit --no-fund 2>/dev/null || npm install --omit=dev --no-audit --no-fund
COPY lib ./lib
COPY server ./server
COPY coordinator ./coordinator
COPY directory ./directory
COPY scripts ./scripts
RUN addgroup -S vault && adduser -S vault -G vault && mkdir -p /data && chown vault:vault /data
USER vault
ENV VAULT_DATA_DIR=/data VAULT_HOST=0.0.0.0
EXPOSE 7600
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:${VAULT_PORT:-7600}/v1/vault/health >/dev/null 2>&1 || exit 1
CMD ["node", "server/gateway.js"]
