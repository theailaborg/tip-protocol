/**
 * @file @tip-protocol/node/src/api.js
 * @description TIP Protocol Node — Express REST API v1
 *
 * Thin orchestrator: creates services, mounts route modules, applies middleware.
 * Business logic lives in services/. HTTP handling lives in routes/.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 */

"use strict";

const path = require("path");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { isTrustedCaller } = require("./middleware/trusted-caller");
const morgan = require("morgan");

const { errorHandler } = require("./middleware/error-handler");
const { getLogger, access: logAccess } = require("./logger");
const { requestId } = require("./middleware/request-id");
const { createConsensusGate } = require("./middleware/consensus-gate");
const { createTimestampFormat } = require("./middleware/timestamp-format");
const { bodyShape } = require("./lib/record-shape");
const { createTxSubmitter } = require("./services/helpers");

// Services
const { createIdentityService } = require("./services/identity-service");
const { createOrgMemberService } = require("./services/org-member-service");
const { createContentService } = require("./services/content-service");
const { createProfileService } = require("./services/profile-service");
const { createKeyService } = require("./services/key-service");
const { createDisputeService } = require("./services/dispute-service");
const { createDisputeDetailsService } = require("./services/dispute-details-service");
const { createRevocationService } = require("./services/revocation-service");
const { createGovernanceService } = require("./services/governance-service");
const { createDomainService } = require("./services/domain-service");
const { createReviewService } = require("./services/review-service");
const { createOversightService } = require("./services/oversight-service");
const { createStatsService } = require("./services/stats-service");
const { createMediaService } = require("./services/media-service");
const { createMediaStorage } = require("./services/media-storage");
const { createChunkedUploadService } = require("./services/chunked-upload-service");
const { createMediaQuotaClient } = require("./services/media-quota-client");
const { createSeatAllowanceClient } = require("./services/seat-allowance-client");
const { createWebsitePagesClient } = require("./services/website-pages-client");
const { createLookupMeter } = require("./services/lookup-meter");
const { createApiKeyClient } = require("./services/api-key-client");
const { createApiKeyMiddleware } = require("./middleware/api-key");

// Routes
const healthRoutes = require("./routes/health");
const nodesRoutes = require("./routes/nodes");
const statsRoutes = require("./routes/stats");
const metricsRoutes = require("./routes/metrics");
const identityRoutes = require("./routes/identity");
const contentRoutes = require("./routes/content");
const disputeRoutes = require("./routes/dispute");
const disputeDetailsRoutes = require("./routes/dispute-details");
const revocationRoutes = require("./routes/revocation");
const governanceRoutes = require("./routes/governance");
const oversightRoutes = require("./routes/oversight");
const dagRoutes = require("./routes/dag");
const domainRoutes = require("./routes/domain");
const reviewRoutes = require("./routes/reviews");
const mediaRoutes = require("./routes/media");
const prescanCallbackRoutes = require("./routes/prescan-callback");

function createApp({ dag, scoring, config, consensus: consensusRef = null, network: networkRef = null, prescanJobs = null }) {
  const { submitTx, submitBatch } = createTxSubmitter(consensusRef);

  // Media storage + service. Backend selected via TIP_MEDIA_BACKEND
  // (fs default for dev/test, s3 for prod). One instance per node —
  // the worker uses fetchForClassifier(); content-service uses
  // resolveRefs(); routes use upload/fetchBytes/head.
  const mediaStorage = createMediaStorage(config.mediaStorage || {});

  // Shared crypto-pool ref for off-thread ML-DSA verify. The pool is
  // created later by consensus/index.js; services that need it set
  // ref.current once consensus starts.
  const cryptoPoolRef = { current: null };

  // Monthly media allowance: disabled unless config.mediaQuota has url + key.
  const mediaQuota = createMediaQuotaClient({ ...config.mediaQuota, log: getLogger("tip.media.quota") });

  // Public lookups counted by type, record owner and API key (node-local).
  // Saved under the data dir, never during tests.
  const lookupMeter = createLookupMeter({
    dataDir: process.env.NODE_ENV === "test" ? null : config.dataDir,
    log: getLogger("tip.lookups"),
  });
  lookupMeter.start();

  // API keys for automated lookups: checked by the operator's billing service
  // when one is configured, otherwise a sent key is ignored.
  const apiKeyClient = createApiKeyClient({ ...(config.apiKeys || {}), log: getLogger("tip.api.keys") });

  const chunkedUploadService = createChunkedUploadService({
    storage: mediaStorage,
    dag,
    cryptoPoolRef,
    mediaLimits: config.mediaLimits,
    log: getLogger("tip.media.chunked"),
    mediaQuota,
    uploadPassSecret: config.nodePrivateKey || null,
  });

  const mediaService = createMediaService({
    storage: mediaStorage, dag,
    mediaLimits: config.mediaLimits,
    selfNodeId: config.nodeRegisteredId || config.nodeId || null,
    cryptoPoolRef,
    chunkedUploadService,
  });

  // Team seats per org: free limit unless config.seats (or the media quota
  // url + key) points at a billing service.
  const seatAllowance = createSeatAllowanceClient({ ...config.seats, log: getLogger("tip.org.seats") });

  // Pages per protected website: unlimited unless config.websitePages (or
  // the media quota url + key) points at a billing service.
  const websitePages = createWebsitePagesClient({ ...(config.websitePages || {}), log: getLogger("tip.website.pages") });

  const ctx = {
    dag, scoring, config, submitTx, submitBatch, seatAllowance, websitePages, mediaQuota,
    consensus: consensusRef, network: networkRef, prescanJobs, mediaService,
  };

  // ── Create services ────────────────────────────────────────────────────────
  const identityService = createIdentityService(ctx);
  const orgMemberService = createOrgMemberService(ctx);
  const contentService = createContentService(ctx);
  const profileService = createProfileService(ctx);
  const keyService = createKeyService(ctx);
  const disputeDetailsService = createDisputeDetailsService(ctx);
  const disputeService = createDisputeService({ ...ctx, disputeDetailsService });
  const revocationService = createRevocationService(ctx);
  const governanceService = createGovernanceService(ctx);
  const domainService = createDomainService(ctx);
  const reviewService = createReviewService(ctx);
  const oversightService = createOversightService({ ...ctx, reviewService });
  const statsService = createStatsService(ctx);

  // ── Build Express app ──────────────────────────────────────────────────────
  const app = express();
  // Proxy hops in front of the node (TIP_TRUST_PROXY), so req.ip and the
  // rate limiter see the real client. Unset keeps the socket address.
  if (config.trustProxy) app.set("trust proxy", config.trustProxy);

  // CORS (before all routes including static)
  app.use(cors({ origin: config.corsOrigins, methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"] }));

  // Static files (before auth/rate-limit)
  app.use("/v1/zk", express.static(path.resolve(__dirname, "../../circuits")));
  app.use("/download", express.static(path.resolve(__dirname, "../../browser-extension")));
  app.get("/scoring", (req, res) => res.sendFile(path.resolve(__dirname, "public/scoring.html")));
  // Operator status page: peers, rounds, state root, sync state. Public, no
  // key; reads only the public endpoints it links to.
  app.get("/", (req, res) => res.json({
    ok: true, status: 200,
    data: { service: "TIP node", status_page: "/status", health: "/health", about: "https://theailab.org" },
  }));
  app.get("/status", (req, res) => res.sendFile(path.resolve(__dirname, "public/status.html")));

  // Middleware
  app.use(requestId);
  app.use(helmet({ contentSecurityPolicy: false }));
  morgan.token("req-id", (req) => req.id);
  // Routine requests go ONLY to access.log (audit trail, separate from the
  // debug/error logs). A failed request (>=400) is the exception: it surfaces in
  // the main logs at warn so it isn't buried. Internal probes are dropped.
  const httpLog = getLogger("tip.http");
  // :remote-addr resolves to req.ip, the same value the rate limiter keys on, so
  // per-IP demand can be measured from the access log before tuning the limit.
  const _accessFmt = ":remote-addr :req-id :method :url :status :response-time ms";
  const _isProbe = (req) => req.path === "/metrics" || req.path === "/health" || req.path === "/v1/health"
    || req.path === "/ready" || req.path === "/v1/ready";
  app.use(morgan(_accessFmt, { stream: { write: (l) => logAccess(l.trimEnd()) }, skip: (req, res) => _isProbe(req) || res.statusCode >= 400 }));
  app.use(morgan(_accessFmt, { stream: { write: (l) => httpLog.warn(l.trimEnd()) }, skip: (req, res) => res.statusCode < 400 }));

  // Ahead of the JSON parser: the classifier signs the raw callback body.
  app.use("/v1", prescanCallbackRoutes.createRouter({ prescanJobs, config }));
  // Body-parser cap = the genesis-configured request_body_max_bytes (25 MB via
  // config), not a hardcoded literal. Sized for content registrations that
  // carry a gzipped perceptual `fingerprints` envelope (a long song's landmark
  // set is ~1-2 MB gzipped; long video pushes higher). See genesis
  // content_limits.request_body_max_bytes.
  // A content lookup carries fingerprints only (the file stays on the caller's
  // device), so it gets a far smaller cap than a registration. Mounted first:
  // the global parser below skips a body already parsed.
  app.use("/v1/content/lookup", express.json({ limit: config.lookupBodyMaxBytes || 2 * 1024 * 1024 }));
  app.use(express.json({ limit: config.requestBodyMaxBytes || 25 * 1024 * 1024 }));
  // Ahead of everything that walks a body or signs, hashes or stores it.
  app.use(bodyShape);
  // Timestamp normalisation: internal code uses integer ms (see
  // shared/time.js); external clients consume ISO 8601. Single
  // conversion seam — applies to every /v1/ request and response.
  // Bidirectional now that the chain-shape migration to ms is complete:
  //   - incoming: ISO 8601 in request bodies → integer ms
  //   - outgoing: integer ms in response bodies → ISO 8601
  app.use(createTimestampFormat({ outgoing: true, incoming: true }));

  // Optional API key (X-TIP-API-Key), checked before the limiter so a valid
  // key gets its own bucket. Keyless requests keep the per-IP limit.
  app.use("/v1/", createApiKeyMiddleware({ client: apiKeyClient }));

  const limiter = rateLimit({
    windowMs: config.rateLimitWindow,
    max: (req) => (req.tipApiKey ? (req.tipApiKey.limit || config.apiKeyRateLimitMax) : config.rateLimitMax),
    keyGenerator: (req) => (req.tipApiKey ? `key:${req.tipApiKey.id}` : req.ip),
    // A trusted caller's content lookups are limited by the lookup limiter alone.
    skip: (req) => req.path === "/content/lookup" && isTrustedCaller(config.lookupTrustedCallers, req, config.lookupTrustedSecret),
    standardHeaders: true, legacyHeaders: false,
    handler: (req, res) => {
      res.status(429).json({
        ok: false,
        status: 429,
        error: {
          message: "Rate limit exceeded. Try again shortly.",
          code: "RATE_LIMITED",
          request_id: req.id || null,
        },
      });
    },
  });
  // /node/* and /constants also answer without the /v1 prefix.
  app.use(["/v1/", "/node", "/constants"], limiter);

  // TIP HTTP headers on all responses
  app.use((req, res, next) => {
    res.setHeader("X-TIP-Node-ID", config.nodeId);
    res.setHeader("X-TIP-Node-Version", config.nodeVersion);
    res.setHeader("X-TIP-Protocol", "TIP/2.0");

    // Wrap successful JSON responses in { ok: true, data: ... }
    // Error responses are wrapped by errorHandler middleware
    const _json = res.json.bind(res);
    res.json = (body) => {
      // Don't double-wrap if already wrapped (by errorHandler)
      if (body && body.ok !== undefined) return _json(body);
      const answer = { ok: true, status: res.statusCode, data: body };
      // "Accepted" is said once the record is on disk: a node that stops before that has not said it.
      const stored = res.statusCode === 202 && typeof dag.stored === "function" ? dag.stored() : null;
      if (!stored) return _json(answer);
      stored.then(() => _json(answer)).catch(next);
      return res;
    };

    next();
  });

  // ── Mount routes ───────────────────────────────────────────────────────────
  const API_VERSION = "/v1";

  // Health check at root (unversioned) + node info routes under /v1
  const healthRouter = healthRoutes.createRouter(ctx);
  app.use(healthRouter);
  app.use(API_VERSION, healthRouter);

  // Observability endpoints — detailed stats for dashboards (heavy-ish
  // payload; not on the /health path so load-balancer probes stay fast).
  app.use(API_VERSION, statsRoutes.createRouter({ dag, config, consensus: consensusRef, network: networkRef, statsService }));

  // Prometheus /metrics — top-level (NOT under /v1) per Prometheus scraper
  // convention. Mounted before the consensus gate so the endpoint is
  // ALWAYS scrapable even while /v1/* writes are 503'd; halt itself is
  // visible via the tip_consensus_halted gauge.
  app.use(metricsRoutes.createRouter({ dag, config, consensus: consensusRef, network: networkRef, lookupMeter }));

  // Consensus-halt gate — 503s write requests (POST/PUT/PATCH/DELETE) when
  // the network is sub-quorum. Reads stay open. Mounted AFTER health + stats
  // so operators can still observe state during a halt; BEFORE business
  // routes so the gate shows up on anything that would touch the mempool.
  app.use(API_VERSION, createConsensusGate({ consensusRef }));

  // All API routes under /v1
  app.use(API_VERSION, identityRoutes.createRouter({ identityService, profileService, keyService, orgMemberService, lookupMeter }));
  app.use(API_VERSION, contentRoutes.createRouter({ contentService, lookupMeter, config }));
  app.use(API_VERSION, disputeRoutes.createRouter({ disputeService }));
  app.use(API_VERSION, disputeDetailsRoutes.createRouter({ disputeDetailsService }));
  app.use(API_VERSION, revocationRoutes.createRouter({ revocationService }));
  app.use(API_VERSION, governanceRoutes.createRouter({ governanceService }));
  app.use(API_VERSION, domainRoutes.createRouter({ domainService }));
  app.use(API_VERSION, reviewRoutes.createRouter({ reviewService }));
  app.use(API_VERSION, oversightRoutes.createRouter({ oversightService, config }));
  app.use(API_VERSION, mediaRoutes.createRouter({ mediaService, chunkedUploadService }));
  app.use(API_VERSION, dagRoutes.createRouter(ctx));
  app.use(API_VERSION, nodesRoutes.createRouter({ dag, config }));

  // ── 404 catch-all (after all routes, before error handler) ─────────────────
  app.use((req, res) => {
    res.status(404).json({
      ok: false,
      status: 404,
      error: {
        message: `${req.method} ${req.path} not found`,
        code: "NOT_FOUND",
        request_id: req.id || null,
      },
    });
  });

  // ── Global error handler (must be last) ────────────────────────────────────
  app.use(errorHandler);

  // Expose select services on the app for out-of-band consumers (e.g. the
  // domain re-verify scheduler in index.js, the prescan worker's media
  // fetch path, the media-retention sweep). The app stays Express-shaped;
  // these are tucked under `app.locals` so they don't collide with routes.
  app.locals.domainService = domainService;
  app.locals.mediaService = mediaService;
  app.locals.mediaStorage = mediaStorage;
  app.locals.governanceService = governanceService;
  app.locals.chunkedUploadService = chunkedUploadService;
  app.locals.cryptoPoolRef = cryptoPoolRef;
  app.locals.lookupMeter = lookupMeter;

  return app;
}

module.exports = { createApp };
