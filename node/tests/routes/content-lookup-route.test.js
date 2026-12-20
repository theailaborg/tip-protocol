"use strict";

// POST /v1/content/lookup over HTTP: public, read-only, its own limit per IP
// (or per API key), a 2 MB body cap, never cached, and the query never lands in
// a URL or the access log.

const path = require("path");
const request = require("supertest");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");

const { initCrypto, generateMLDSAKeypair, shake256 } = require(path.join(SHARED, "crypto"));
const { hashKey } = require(path.join(SRC, "services", "api-key-client"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createApp } = require(path.join(SRC, "api"));

beforeAll(async () => { await initCrypto(); });

const KEY = "tipk_" + "K".repeat(40);
const FILE = shake256("photo bytes");

function appWith({ lookupRateLimitMax = 3, apiKeys } = {}) {
  const nodeKp = generateMLDSAKeypair();
  const config = {
    nodeId: "test-node-lookup", nodeRegisteredId: "test-node-lookup", nodeVersion: "test", nodeType: "full",
    region: "US", publicUrl: "http://localhost:4000", peers: [], chainId: "tip-testnet", corsOrigins: "*",
    nodePrivateKey: nodeKp.privateKey, nodePublicKey: nodeKp.publicKey,
    rateLimitWindow: 60 * 1000, rateLimitMax: 1000, apiKeyRateLimitMax: 6000, lookupRateLimitMax,
    mediaLimits: require(path.join(SHARED, "constants")).MEDIA_LIMITS,
    apiKeys,
  };
  const dag = initDAG({ dbPath: ":memory:" });
  dag.saveContent({
    ctid: "OH-0123456789abcd-0001", origin_code: "OH", cna_version: "CNA-2.2", content_hash: shake256("record"),
    author_tip_id: "tip://id/US-0123456789abcdef", signer_tip_id: "tip://id/US-0123456789abcdef",
    authors: [], status: "registered", registered_at: 1767225600000, registered_urls: [],
    media: [{ media_id: FILE, mime: "image/jpeg" }], extras: {},
  });
  return createApp({ dag, scoring: initScoring(dag, config), config });
}

const post = (app, body, key) => {
  const r = request(app).post("/v1/content/lookup").send(body);
  return key ? r.set("X-TIP-API-Key", key) : r;
};

test("answers an exact file match, uncached, with ISO dates", async () => {
  const app = appWith();
  const r = await post(app, { items: [{ exact: FILE }] });
  expect(r.status).toBe(200);
  expect(r.headers["cache-control"]).toBe("no-store");
  const card = r.body.data.items[0].exact[0];
  expect(card).toMatchObject({ ctid: "OH-0123456789abcd-0001", match: "file", origin_code: "OH" });
  expect(card.registered_at).toBe("2026-01-01T00:00:00.000Z");
});

test("bad input is a 400, not a crash", async () => {
  const app = appWith({ lookupRateLimitMax: 100 });
  expect((await post(app, { items: [{ exact: "nope" }] })).status).toBe(400);
  expect((await post(app, "not json").set("Content-Type", "application/json")).status).toBe(400);
  expect((await request(app).get("/v1/content/lookup")).status).toBe(404); // GET resolves a ctid named "lookup"
});

test("a body over 2 MB is refused before any work", async () => {
  const app = appWith({ lookupRateLimitMax: 100 });
  const big = { items: [{ exact: FILE, perceptual: { kind: "image", profile: "cf-image-1", pdq: "ab".repeat(32), pad: "x".repeat(2.2 * 1024 * 1024) } }] };
  expect((await post(app, big)).status).toBe(413);
});

test("keyless callers get their own lookup limit per IP", async () => {
  const app = appWith({ lookupRateLimitMax: 3 });
  for (let i = 0; i < 3; i++) expect((await post(app, { items: [{ exact: FILE }] })).status).toBe(200);
  const r = await post(app, { items: [{ exact: FILE }] });
  expect(r.status).toBe(429);
  expect(r.body.error.code).toBe("RATE_LIMITED");
});

test("a caller with an API key (such as the Verification Portal) uses the key's own bucket", async () => {
  const fetch = async (url, init) => {
    const { key_hash } = JSON.parse(init.body);
    const body = key_hash === hashKey(KEY) ? { valid: true, key_id: "vp", org_tip_id: "tip://id/US-1111111111111111", rate_limit_per_min: 10 } : { valid: false };
    return { ok: true, status: 200, text: async () => JSON.stringify(body) };
  };
  const app = appWith({ lookupRateLimitMax: 1, apiKeys: { url: "https://b.example", key: "qk", fetch } });
  expect((await post(app, { items: [{ exact: FILE }] })).status).toBe(200);
  expect((await post(app, { items: [{ exact: FILE }] })).status).toBe(429);
  for (let i = 0; i < 10; i++) expect((await post(app, { items: [{ exact: FILE }] }, KEY)).status).toBe(200);
  expect((await post(app, { items: [{ exact: FILE }] }, KEY)).status).toBe(429);
});

describe("trusted callers (the Verification Portal on the private network)", () => {
  const { parseTrustedCallers, parseTrustedSecret, isTrustedCaller, clientKey } = require(path.join(SRC, "middleware", "trusted-caller"));
  const SECRET = "s".repeat(40);
  const hash = parseTrustedSecret(SECRET);

  test("parsing refuses junk, ranges that are too wide and weak secrets", () => {
    expect(parseTrustedCallers("")).toBeNull();
    expect(() => parseTrustedCallers("not-an-ip")).toThrow();
    expect(() => parseTrustedCallers("0.0.0.0/0")).toThrow();
    expect(() => parseTrustedCallers("10.0.0.0/4")).toThrow();
    expect(() => parseTrustedCallers("::/0")).toThrow();
    expect(parseTrustedSecret("")).toBeNull();
    expect(() => parseTrustedSecret("short")).toThrow();
    expect(() => parseTrustedSecret("x".repeat(40) + " ")).toThrow();
  });

  test("trust needs the listed address AND the secret, never through Cloudflare or X-Forwarded-For", () => {
    const l = parseTrustedCallers("172.31.5.9, 10.1.0.0/16");
    const req = (a, headers = {}) => ({ socket: { remoteAddress: a }, headers: { "x-tip-lookup-key": SECRET, ...headers } });
    expect(isTrustedCaller(l, req("172.31.5.9"), hash)).toBe(true);
    expect(isTrustedCaller(l, req("::ffff:10.1.2.3"), hash)).toBe(true);
    expect(isTrustedCaller(l, req("172.31.5.9"), null)).toBe(false);                          // no secret configured
    expect(isTrustedCaller(l, req("172.31.5.9", { "x-tip-lookup-key": "t".repeat(40) }), hash)).toBe(false);
    expect(isTrustedCaller(l, { socket: { remoteAddress: "172.31.5.9" }, headers: {} }, hash)).toBe(false);
    expect(isTrustedCaller(l, req("172.31.5.10"), hash)).toBe(false);
    expect(isTrustedCaller(l, req("172.31.5.9", { "cf-ray": "x" }), hash)).toBe(false);
    expect(isTrustedCaller(l, req("172.31.5.9", { "cf-connecting-ip": "1.2.3.4" }), hash)).toBe(false);
    expect(isTrustedCaller(l, req("203.0.113.9", { "x-forwarded-for": "172.31.5.9" }), hash)).toBe(false);
  });

  test("keyless callers are counted per IPv4 address and per IPv6 /64", () => {
    expect(clientKey("203.0.113.9")).toBe("203.0.113.9");
    expect(clientKey("::ffff:203.0.113.9")).toBe("203.0.113.9");
    expect(clientKey("2001:db8:1:2:aaaa::1")).toBe(clientKey("2001:db8:1:2:bbbb:cccc:dddd:eeee"));
    expect(clientKey("2001:db8:1:2::1")).not.toBe(clientKey("2001:db8:1:3::1"));
  });

  function trustedApp(raw, secret = SECRET) {
    const nodeKp = generateMLDSAKeypair();
    const config = {
      nodeId: "test-node-lookup", nodeRegisteredId: "test-node-lookup", nodeVersion: "test", nodeType: "full",
      region: "US", publicUrl: "http://localhost:4000", peers: [], chainId: "tip-testnet", corsOrigins: "*",
      nodePrivateKey: nodeKp.privateKey, nodePublicKey: nodeKp.publicKey,
      rateLimitWindow: 60 * 1000, rateLimitMax: 2, apiKeyRateLimitMax: 6000, lookupRateLimitMax: 1,
      lookupTrustedCallers: parseTrustedCallers(raw), lookupTrustedSecret: parseTrustedSecret(secret), lookupTrustedRateMax: 50,
      mediaLimits: require(path.join(SHARED, "constants")).MEDIA_LIMITS,
    };
    const dag = initDAG({ dbPath: ":memory:" });
    return createApp({ dag, scoring: initScoring(dag, config), config });
  }
  const send = (app, headers = {}) => request(app).post("/v1/content/lookup").set(headers).send({ items: [{ exact: FILE }] });

  test("the trusted caller gets its own higher limit and skips the global per-IP one", async () => {
    const app = trustedApp("127.0.0.1,::1");
    for (let i = 0; i < 10; i++) expect((await send(app, { "X-TIP-Lookup-Key": SECRET })).status).toBe(200);
  });

  test("the right address without the secret, or through Cloudflare, is an ordinary caller", async () => {
    const app = trustedApp("127.0.0.1,::1");
    expect((await send(app)).status).toBe(200);
    expect((await send(app)).status).toBe(429);
    const app2 = trustedApp("127.0.0.1,::1");
    expect((await send(app2, { "X-TIP-Lookup-Key": SECRET, "cf-ray": "abc" })).status).toBe(200);
    expect((await send(app2, { "X-TIP-Lookup-Key": SECRET, "cf-ray": "abc" })).status).toBe(429);
  });

  test("without a secret configured nobody is trusted", async () => {
    const app = trustedApp("127.0.0.1,::1", "");
    expect((await send(app, { "X-TIP-Lookup-Key": SECRET })).status).toBe(200);
    expect((await send(app, { "X-TIP-Lookup-Key": SECRET })).status).toBe(429);
  });
});

test("a lookup stays open while consensus is halted; writes do not", () => {
  const { createConsensusGate } = require(path.join(SRC, "middleware", "consensus-gate"));
  const gate = createConsensusGate({ consensusRef: { current: { isConsensusHalted: () => ({ halted: true, reason: "test" }) } } });
  const run = (method, p) => {
    let passed = false; let status = null;
    const res = { status(c) { status = c; return this; }, json() { return this; }, set() { return this; }, setHeader() {} };
    gate({ method, path: p, headers: {} }, res, () => { passed = true; });
    return passed ? "next" : status;
  };
  expect(run("POST", "/content/lookup")).toBe("next");
  expect(run("POST", "/content/register")).toBe(503);
});
