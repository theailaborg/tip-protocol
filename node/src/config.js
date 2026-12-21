/**
 * @file @tip-protocol/node/src/config.js
 * @description Configuration loader with environment variable overrides.
 *
 * All settings can be overridden via environment variables.
 * Copy .env.example to .env and customise before starting the node.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * @author    Dinesh Mendhe <chairman@theailab.org>
 */

"use strict";

const fs = require("fs");
const path = require("path");
const { MEDIA_LIMITS, MEDIA_QUOTA_CLIENT, PRESCAN_FAIL_OPEN_AFTER_MS, TEXT_LSH, DOCUMENT_MATCH } = require("../../shared/constants");
const { CONTENT_LIMITS } = require("../../shared/protocol-constants");

// Fail closed: dev-gated paths check NODE_ENV !== "production", so an unset
// NODE_ENV must behave as production, never as an open dev gate.
if (!process.env.NODE_ENV) process.env.NODE_ENV = "production";

// Read `${name}_FILE` (a mounted Docker/K8s secret, trimmed) when set, else the
// `${name}` env value. File wins so prod can keep the key off the environment.
function secretFromEnvOrFile(name) {
  const file = process.env[`${name}_FILE`];
  if (file) {
    try { return fs.readFileSync(file, "utf8").trim() || null; }
    catch (e) { throw new Error(`${name}_FILE is set to "${file}" but unreadable: ${e.message}`); }
  }
  return process.env[name] || null;
}

// Resolve the node keypair: TIP_NODE_CREDENTIALS_FILE (a .tip.json with both
// keys, written by seed.js/register-node.js) wins over the per-key env vars,
// so the .env never has to inline the secret.
function loadNodeKeypair() {
  const credFile = process.env.TIP_NODE_CREDENTIALS_FILE;
  if (credFile) {
    let doc;
    try { doc = JSON.parse(fs.readFileSync(credFile, "utf8")); }
    catch (e) { throw new Error(`TIP_NODE_CREDENTIALS_FILE "${credFile}" is unreadable or not valid JSON: ${e.message}`); }
    return { privateKey: doc.private_key || null, publicKey: doc.public_key || null, nodeId: doc.node_id || null };
  }
  return {
    privateKey: secretFromEnvOrFile("TIP_NODE_PRIVATE_KEY"),
    publicKey: secretFromEnvOrFile("TIP_NODE_PUBLIC_KEY"),
    nodeId: null,
  };
}

// Consensus-gate override (epoch ms). A set-but-unparseable value must not
// fall back silently: the node would then disagree with the fleet.
function _epochMsOverride(name) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return undefined;
  const n = parseInt(raw, 10);
  if (!Number.isFinite(n) || String(n) !== raw.trim()) {
    throw new Error(`${name} must be an integer epoch-ms value, got "${raw}"`);
  }
  return n;
}

// Express "trust proxy": unset or "false" means none (req.ip is the socket
// address, as before); a whole number is the count of proxy hops in front of
// the node; anything else is a comma list of addresses or subnets
// ("loopback, uniquelocal"). "true" is refused: it would trust any client's
// X-Forwarded-For and let it pick its own rate-limit bucket.
function _trustProxy(raw) {
  if (raw === undefined || raw === "" || raw === "false") return false;
  if (raw === "true") throw new Error("TIP_TRUST_PROXY=true would trust every client's X-Forwarded-For; give the hop count or the proxy addresses");
  if (/^\d+$/.test(raw.trim())) return parseInt(raw, 10);
  return raw.split(",").map(s => s.trim()).filter(Boolean);
}

function loadConfig() {
  const nodeKeys = loadNodeKeypair();

  // The signing key defines the identity: credential node_id wins, and a
  // contradicting TIP_NODE_ID is fatal, a node announcing an id its key
  // does not back runs as a peer-rejected silent spectator (2026-07-10).
  if (nodeKeys.nodeId && process.env.TIP_NODE_ID && process.env.TIP_NODE_ID !== nodeKeys.nodeId) {
    throw new Error(`TIP_NODE_ID (${process.env.TIP_NODE_ID}) does not match the credential file node_id (${nodeKeys.nodeId}). The signing key defines the identity; fix TIP_NODE_ID or point TIP_NODE_CREDENTIALS_FILE at the right key.`);
  }
  const { shake256: _shake } = require("../../shared/crypto");
  const defaultNodeId = nodeKeys.nodeId || process.env.TIP_NODE_ID ||
    _shake(require("os").hostname() + "tip-node-v2")
      .slice(0, 16);

  return {
    // ── Node identity ──────────────────────────────────────────────────────────
    nodeId: defaultNodeId,
    nodeType: process.env.TIP_NODE_TYPE || "full",  // full | light | vp | archive
    region: process.env.TIP_REGION || "US",
    nodeVersion: process.env.TIP_BUILD_VERSION || require("../package.json").version,

    // ── Network ───────────────────────────────────────────────────────────────
    port: parseInt(process.env.PORT || "4000", 10),
    host: process.env.HOST || "0.0.0.0",
    publicUrl: process.env.TIP_PUBLIC_URL || `http://localhost:4000`,
    publicIp: process.env.TIP_PUBLIC_IP || null,    // external IP for bootstrap_addr in health
    p2pPort: parseInt(process.env.TIP_P2P_PORT || "4001", 10),
    bootstrapPeers: parsePeers(process.env.TIP_BOOTSTRAP_PEERS),

    // ── Storage ───────────────────────────────────────────────────────────────
    dataDir: process.env.TIP_DATA_DIR || path.resolve(process.cwd(), "data"),
    dbPath: process.env.TIP_DB_PATH || path.resolve(process.cwd(), "data", "tip.db"),

    // ── Database (Knex adapter) ───────────────────────────────────────────────
    // dbDriver=sqlite → built-in SQLiteStore (default for dev/test)
    // dbDriver=postgres|mariadb|mysql|mssql|oracle → KnexAdapter
    dbDriver: process.env.DB_DRIVER || null,
    dbUrl: process.env.DATABASE_URL || null,
    dbHost: process.env.DB_HOST || "localhost",
    dbPort: process.env.DB_PORT ? parseInt(process.env.DB_PORT, 10) : null,
    dbName: process.env.DB_NAME || "tip_protocol",
    dbUser: process.env.DB_USER || "tip",
    dbPassword: process.env.DB_PASSWORD || "",
    dbSsl: process.env.DB_SSL === "true",
    dbSslRejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== "false",
    dbPoolMin: parseInt(process.env.DB_POOL_MIN || "2", 10),
    dbPoolMax: parseInt(process.env.DB_POOL_MAX || "10", 10),

    // ── Security ──────────────────────────────────────────────────────────────
    nodePrivateKey: nodeKeys.privateKey,
    nodePublicKey: nodeKeys.publicKey,

    // ── Rate limiting ─────────────────────────────────────────────────────────
    // Overridable via env for high-throughput dev / UAT runs that
    // intentionally fire many requests from one IP (the comprehensive
    // signature-unification UAT walks ~30 endpoints + polls tx commit
    // status, easily exceeding the prod default of 200/min).
    rateLimitWindow: parseInt(process.env.TIP_RATE_LIMIT_WINDOW_MS || `${60 * 1000}`, 10),
    rateLimitMax: parseInt(process.env.TIP_RATE_LIMIT_MAX || "200", 10),
    // A request with a valid API key gets its own bucket at this limit per
    // window, or the per-key limit the billing service returns.
    apiKeyRateLimitMax: parseInt(process.env.TIP_API_KEY_RATE_LIMIT_MAX || "6000", 10),
    // POST /v1/content/lookup: checks per minute per IP (keyless), and its body cap.
    lookupRateLimitMax: parseInt(process.env.TIP_LOOKUP_RATE_LIMIT_MAX || "30", 10),
    lookupBodyMaxBytes: parseInt(process.env.TIP_LOOKUP_BODY_MAX_BYTES || `${2 * 1024 * 1024}`, 10),
    // Callers (address or CIDR) that answer for many visitors, such as the
    // Verification Portal on the private network: their own higher limit.
    lookupTrustedCallers: require("./middleware/trusted-caller").parseTrustedCallers(process.env.TIP_LOOKUP_TRUSTED_CALLERS),
    lookupTrustedSecret: require("./middleware/trusted-caller").parseTrustedSecret(process.env.TIP_LOOKUP_TRUSTED_SECRET),
    lookupTrustedRateMax: parseInt(process.env.TIP_LOOKUP_TRUSTED_RATE_MAX || "30000", 10),
    trustProxy: _trustProxy(process.env.TIP_TRUST_PROXY),
    // API keys for automated lookups (optional billing service, same channel
    // as mediaQuota); see services/api-key-client.js.
    apiKeys: {
      url: process.env.TIP_API_KEYS_URL || process.env.TIP_MEDIA_QUOTA_URL || "",
      key: process.env.TIP_API_KEYS_KEY || process.env.TIP_MEDIA_QUOTA_KEY || "",
      timeoutMs: parseInt(process.env.TIP_API_KEYS_TIMEOUT_MS || "", 10) || 1500,
    },

    // ── DAG settings ──────────────────────────────────────────────────────────
    dagMaxPrevRefs: 2,            // each tx references 2 prior txs
    dagSyncInterval: 30 * 1000,    // 30 seconds between peer syncs

    // ── Trust scoring ─────────────────────────────────────────────────────────
    initialScore: 500,
    initialScoreAttested: 550,
    maxScore: 1000,
    minScore: 0,
    dailyVerifyScoreCap: 10,      // max score gain per day from verifications
    jurorMonthlyMax: 20,      // max jury cases per TIP-ID per 30 days
    // reg_credit cap activation override (epoch-ms). Unset => the constant.
    // Consensus gate: MUST match on every node; for activating the cap on an
    // isolated test cluster before the mainnet date.
    regCreditCapActivationMs: process.env.TIP_REG_CREDIT_CAP_ACTIVATION_MS
      ? parseInt(process.env.TIP_REG_CREDIT_CAP_ACTIVATION_MS, 10) : undefined,
    // Org roster activation override (epoch-ms). Same consensus-gate rule as
    // above: identical on every node, or an isolated test cluster only.
    orgMembersActivationMs: _epochMsOverride("TIP_ORG_MEMBERS_ACTIVATION_MS"),
    keyRetirementActivationMs: _epochMsOverride("TIP_KEY_RETIREMENT_ACTIVATION_MS"),
    scoreCauseCheckActivationMs: _epochMsOverride("TIP_SCORE_CAUSE_CHECK_ACTIVATION_MS"),
    prescanReviewCapActivationMs: _epochMsOverride("TIP_PRESCAN_REVIEW_CAP_ACTIVATION_MS"),
    prescanReviewCloseActivationMs: _epochMsOverride("TIP_PRESCAN_REVIEW_CLOSE_ACTIVATION_MS"),
    authorExtraRolesActivationMs: _epochMsOverride("TIP_AUTHOR_EXTRA_ROLES_ACTIVATION_MS"),
    // Read again by schemas/_org-members.js, since the signature check has no config.
    orgMemberExtraRolesActivationMs: _epochMsOverride("TIP_ORG_MEMBER_EXTRA_ROLES_ACTIVATION_MS"),
    // Read again by schemas/_org-members.js, since the signature check has no config.
    orgMemberRolesChangeActivationMs: _epochMsOverride("TIP_ORG_MEMBER_ROLES_CHANGE_ACTIVATION_MS"),
    labIssuedOrgsActivationMs: _epochMsOverride("TIP_LAB_ISSUED_ORGS_ACTIVATION_MS"),

    // ── Pre-scan (v2 FIX-03) ──────────────────────────────────────────────────
    preScanEnabled: true,
    preScanDefaultThreshold: 0.85,

    // ── Scheduler interval (node-local tuning, not a protocol constant) ────────
    // Verdicts, score effects and clean-record bonuses are event-driven off
    // consensus commits; peer health is the only timed job left.
    peerHealthInterval: parseInt(process.env.TIP_PEER_HEALTH_MS || 30 * 1000, 10),            // 30 seconds

    // ── Media size limits (node-level, client-side enforcement) ────────────────
    mediaLimits: {
      max_video_bytes: parseInt(process.env.TIP_MAX_VIDEO_BYTES || MEDIA_LIMITS.max_video_bytes, 10),
      max_image_bytes: parseInt(process.env.TIP_MAX_IMAGE_BYTES || MEDIA_LIMITS.max_image_bytes, 10),
      max_audio_bytes: parseInt(process.env.TIP_MAX_AUDIO_BYTES || MEDIA_LIMITS.max_audio_bytes, 10),
      max_document_bytes: parseInt(process.env.TIP_MAX_DOCUMENT_BYTES || MEDIA_LIMITS.max_document_bytes, 10),
      max_text_bytes: parseInt(process.env.TIP_MAX_TEXT_BYTES || MEDIA_LIMITS.max_text_bytes, 10),
      // Per-post media[] item ceiling. Comes from protocol-constants
      // (CONTENT_LIMITS.media_items_max), surfaced here so the schema
      // validator gates request size before storage IO.
      media_items_max: CONTENT_LIMITS.MEDIA_ITEMS_MAX,
    },

    // ── Monthly media allowance (optional billing service) ────────────────────
    // Off unless both url and key are set; see services/media-quota-client.js.
    mediaQuota: {
      url: process.env.TIP_MEDIA_QUOTA_URL || "",
      key: process.env.TIP_MEDIA_QUOTA_KEY || "",
      timeoutMs: parseInt(process.env.TIP_MEDIA_QUOTA_TIMEOUT_MS || "", 10) || MEDIA_QUOTA_CLIENT.TIMEOUT_MS,
    },

    // ── Website pages (optional billing service) ──────────────────────────────
    // Same channel as mediaQuota; see services/website-pages-client.js.
    websitePages: {
      url: process.env.TIP_WEBSITE_PAGES_URL || process.env.TIP_MEDIA_QUOTA_URL || "",
      key: process.env.TIP_WEBSITE_PAGES_KEY || process.env.TIP_MEDIA_QUOTA_KEY || "",
      timeoutMs: parseInt(process.env.TIP_WEBSITE_PAGES_TIMEOUT_MS || "", 10) || 3000,
    },

    // Where this node fetches site snapshot fingerprint packs by hash (comma-
    // separated base URLs, tried in order). Empty: snapshots are recorded but
    // not indexed for similar search or page reads.
    siteArchiveUrls: (process.env.TIP_SITE_ARCHIVE_URLS || "").split(",").map(s => s.trim()).filter(Boolean),

    // ── Team seats (optional billing service) ─────────────────────────────────
    // Same channel as mediaQuota; see services/seat-allowance-client.js.
    seats: {
      url: process.env.TIP_SEATS_URL || process.env.TIP_MEDIA_QUOTA_URL || "",
      key: process.env.TIP_SEATS_KEY || process.env.TIP_MEDIA_QUOTA_KEY || "",
      timeoutMs: parseInt(process.env.TIP_SEATS_TIMEOUT_MS || "", 10) || 3000,
    },

    // Express body-parser cap (genesis content_limits.request_body_max_bytes).
    // Surfaced here so api.js sets the limit from config (resolved after
    // ProtocolConstants init) rather than reaching into the throwing getter at
    // app-build time. Registrations carry a gzipped perceptual fingerprints
    // envelope, so this must comfortably exceed media+text JSON.
    requestBodyMaxBytes: CONTENT_LIMITS.REQUEST_BODY_MAX_BYTES,

    // ── Public API endpoint ─────────────────────────────────────────────────
    // This node's public-facing origin (https://host[:port]). Announced on
    // chain via NODE_ENDPOINT_UPDATED at boot when it differs from the
    // nodes row — peers redirect reviewers here for media this node holds.
    // Optional: nodes without a public surface simply never announce.
    apiEndpoint: process.env.TIP_API_ENDPOINT || null,

    // ── Classifier callbacks ──────────────────────────────────────────────────
    // Verifies the classifier's signed job callbacks; blank means no callback_url
    // is sent and prescan jobs are polled.
    classifierCallbackSecret: process.env.TIP_CLASSIFIER_CALLBACK_SECRET || "",
    // Node policy: how long content may sit unscanned before any node commits
    // the neutral verdict. The fleet's effective window is the shortest running.
    prescanFailOpenAfterMs: parseInt(process.env.TIP_PRESCAN_FAIL_OPEN_AFTER_MS || "", 10) || PRESCAN_FAIL_OPEN_AFTER_MS,

    // ── Text near-duplicate matching ──────────────────────────────────────────
    // The LSH band scheme that answers, and an optional second scheme indexed and
    // timed beside it (measurement only). Validated at boot.
    textLshScheme: process.env.TIP_TEXT_LSH_SCHEME || TEXT_LSH.DEFAULT_SCHEME,
    textLshShadow: process.env.TIP_TEXT_LSH_SHADOW || "",
    // Passage keys held by more owners than this are skipped when finding similar documents.
    docPassageMaxOwners: parseInt(process.env.TIP_DOC_PASSAGE_MAX_OWNERS || "", 10) || DOCUMENT_MATCH.MAX_KEY_OWNERS,

    // ── CORS ──────────────────────────────────────────────────────────────────
    corsOrigins: parseCorsOrigins(process.env.TIP_CORS_ORIGINS),

    // ── Observability ─────────────────────────────────────────────────────────
    // When set, GET /metrics requires `Authorization: Bearer <token>` so the
    // endpoint can ride the public API port and still be scrape-only.
    metricsToken: process.env.TIP_METRICS_TOKEN || null,
    // GET /v1/oversight (the operator's view of every review, jury and expert
    // panel seat) answers only with this bearer token; unset = 403.
    oversightToken: process.env.TIP_OVERSIGHT_TOKEN || null,

    // ── Logging ───────────────────────────────────────────────────────────────
    logLevel: process.env.TIP_LOG_LEVEL || "info",
  };
}

function parsePeers(envVal) {
  if (!envVal) return [];
  return envVal.split(",").map(p => p.trim()).filter(Boolean);
}

function parseCorsOrigins(envVal) {
  if (!envVal || envVal.trim() === "*") return "*";
  return envVal.split(",").map(o => o.trim()).filter(Boolean);
}

module.exports = { loadConfig, parseTrustProxy: _trustProxy };
