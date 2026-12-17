# TIP Vault services (gateway, audit service, key log, witness). One image, the command
# picks the role. Runs as a non-root user with a read-only root filesystem in Compose.
# Each service runs in its own container. On a TIP node machine, run it only through deploy/
# (founder decision, 2026-12-14): hard CPU, memory, process and disk caps, a lower CPU weight
# than the node, its own network and data folder (uncapped it measured +11% slowest-round gap).
# Node 22 LTS (2026-12-16): the AWS SDK drops Node 20 in January 2027, and Node 22 also
# fixes a test run that never exited on Node 20.6 (test/copies.test.js).
ARG NODE_IMAGE=node:22-alpine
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
# Each role names its own health path (place /v1/vault/health, audit /v1/coord/health, key log
# /v1/dir/checkpoint, witness any path); any answer below 500 means the service is up.
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:'+(process.env.VAULT_PORT||7600)+(process.env.VAULT_HEALTH_PATH||'/v1/vault/health')).then(r=>process.exit(r.status<500?0:1),()=>process.exit(1))"
CMD ["node", "server/gateway.js"]
