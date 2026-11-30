/**
 * @file tests/routes/api-keys-and-rate-limit.test.js
 * @description Optional API keys for automated lookups. The node sends only a
 * key's SHA-256 to the operator's billing service, caches the answer, gives a
 * valid key its own rate-limit bucket, refuses a key the service rejected,
 * and serves the request as keyless when the key cannot be checked. Also
 * TIP_TRUST_PROXY parsing.
 */
"use strict";

const path = require("path");
const crypto = require("crypto");
const request = require("supertest");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");

const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { createApiKeyClient, hashKey } = require(path.join(SRC, "services", "api-key-client"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createApp } = require(path.join(SRC, "api"));

const GOOD = "tipk_" + "A".repeat(40);
const BAD = "tipk_" + "B".repeat(40);
const OTHER = "tipk_" + "C".repeat(40);
const UNKNOWN_ID = encodeURIComponent("tip://id/US-0000000000000000");

beforeAll(async () => { await initCrypto(); });

// A billing service that knows GOOD (id key_good, 5 a minute) and refuses BAD.
function fakeService({ down = false } = {}) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    if (down) throw new Error("connect ECONNREFUSED");
    const { key_hash } = JSON.parse(init.body);
    const body = key_hash === hashKey(GOOD)
      ? { valid: true, key_id: "key_good", org_tip_id: "tip://id/GB-1111111111111111", rate_limit_per_min: 5 }
      : { valid: false };
    return { ok: true, status: 200, text: async () => JSON.stringify(body) };
  };
  return { fetch, calls };
}

describe("api key client", () => {
  test("sends only the key's SHA-256, with the quota key, and caches the answer", async () => {
    const svc = fakeService();
    const c = createApiKeyClient({ url: "https://billing.example/", key: "qk", fetch: svc.fetch });
    const a = await c.check(GOOD);
    expect(a).toEqual({ valid: true, key_id: "key_good", org_tip_id: "tip://id/GB-1111111111111111", rate_limit_per_min: 5 });
    expect(svc.calls).toHaveLength(1);
    expect(svc.calls[0].url).toBe("https://billing.example/api/api-keys/check");
    expect(svc.calls[0].init.headers["X-TIP-Quota-Key"]).toBe("qk");
    expect(svc.calls[0].init.body).toBe(JSON.stringify({ key_hash: crypto.createHash("sha256").update(GOOD).digest("hex") }));
    expect(svc.calls[0].init.body).not.toContain(GOOD);
    await c.check(GOOD);
    expect(svc.calls).toHaveLength(1);
  });

  test("a refused key is remembered as refused", async () => {
    const svc = fakeService();
    const c = createApiKeyClient({ url: "https://b.example", key: "qk", fetch: svc.fetch });
    expect(await c.check(BAD)).toEqual({ valid: false });
    expect(await c.check(BAD)).toEqual({ valid: false });
    expect(svc.calls).toHaveLength(1);
  });

  test("a malformed key, no service, or a service that is down all mean cannot tell (null)", async () => {
    const svc = fakeService({ down: true });
    const warn = jest.fn();
    const c = createApiKeyClient({ url: "https://b.example", key: "qk", fetch: svc.fetch, log: { warn } });
    expect(await c.check("not-a-key")).toBeNull();
    expect(svc.calls).toHaveLength(0);
    expect(await c.check(GOOD)).toBeNull();
    expect(warn.mock.calls[0][0]).not.toContain(GOOD);
    expect(await createApiKeyClient({ url: "", key: "", fetch: svc.fetch }).check(GOOD)).toBeNull();
  });

  test("a malformed service answer is treated as unavailable", async () => {
    const fetch = async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ valid: true }) });
    const c = createApiKeyClient({ url: "https://b.example", key: "qk", fetch, log: { warn: () => {} } });
    expect(await c.check(GOOD)).toBeNull();
  });
});

describe("the node with API keys and the limiter", () => {
  function appWith({ apiKeys, rateLimitMax = 3 } = {}) {
    const nodeKp = generateMLDSAKeypair();
    const config = {
      nodeId: "test-node-keys", nodeRegisteredId: "test-node-keys", nodeVersion: "test", nodeType: "full",
      region: "US", publicUrl: "http://localhost:4000", peers: [], chainId: "tip-testnet", corsOrigins: "*",
      nodePrivateKey: nodeKp.privateKey, nodePublicKey: nodeKp.publicKey,
      rateLimitWindow: 60 * 1000, rateLimitMax, apiKeyRateLimitMax: 6000,
      mediaLimits: require(path.join(SHARED, "constants")).MEDIA_LIMITS,
      apiKeys,
    };
    const dag = initDAG({ dbPath: ":memory:" });
    return createApp({ dag, scoring: initScoring(dag, config), config });
  }
  const get = (app, key) => {
    const r = request(app).get(`/v1/identity/${UNKNOWN_ID}`);
    return key ? r.set("X-TIP-API-Key", key) : r;
  };

  test("no key: served as before, limited per client", async () => {
    const app = appWith({ apiKeys: { url: "https://b.example", key: "qk", fetch: fakeService().fetch } });
    for (let i = 0; i < 3; i++) expect((await get(app)).status).toBe(404);
    expect((await get(app)).status).toBe(429);
  });

  test("a valid key has its own bucket at its own limit, apart from keyless traffic", async () => {
    const app = appWith({ apiKeys: { url: "https://b.example", key: "qk", fetch: fakeService().fetch } });
    for (let i = 0; i < 3; i++) await get(app);
    expect((await get(app)).status).toBe(429);           // keyless bucket full
    for (let i = 0; i < 5; i++) expect((await get(app, GOOD)).status).toBe(404);
    expect((await get(app, GOOD)).status).toBe(429);     // the key's 5 a minute
  });

  test("a refused key is answered 401 api_key_invalid; a malformed one too", async () => {
    const app = appWith({ apiKeys: { url: "https://b.example", key: "qk", fetch: fakeService().fetch }, rateLimitMax: 100 });
    const r = await get(app, BAD);
    expect(r.status).toBe(401);
    expect(r.body.error.code).toBe("api_key_invalid");
    expect((await get(app, "hello")).status).toBe(401);
  });

  test("when the key service is down the request is served as keyless", async () => {
    const app = appWith({ apiKeys: { url: "https://b.example", key: "qk", fetch: fakeService({ down: true }).fetch, log: { warn() {} } }, rateLimitMax: 100 });
    expect((await get(app, OTHER)).status).toBe(404);
  });

  test("a node with no key service ignores the header", async () => {
    const app = appWith({ apiKeys: { url: "", key: "" }, rateLimitMax: 100 });
    expect((await get(app, BAD)).status).toBe(404);
  });

  test("the lookup meter counts the key's id", async () => {
    const app = appWith({ apiKeys: { url: "https://b.example", key: "qk", fetch: fakeService().fetch }, rateLimitMax: 100 });
    await get(app, GOOD);
    expect(app.locals.lookupMeter.snapshot().current.by_key.tipid).toEqual({ key_good: 1 });
  });
});

describe("TIP_TRUST_PROXY", () => {
  const { parseTrustProxy } = require(path.join(SRC, "config"));
  test("unset or false trusts no proxy; a number is the hop count; a list is addresses", () => {
    expect(parseTrustProxy(undefined)).toBe(false);
    expect(parseTrustProxy("")).toBe(false);
    expect(parseTrustProxy("false")).toBe(false);
    expect(parseTrustProxy("1")).toBe(1);
    expect(parseTrustProxy("loopback, 10.0.0.0/8")).toEqual(["loopback", "10.0.0.0/8"]);
  });
  test("true is refused, since any client could choose its own bucket", () => {
    expect(() => parseTrustProxy("true")).toThrow("TIP_TRUST_PROXY=true");
  });
  test("with one proxy hop the limiter sees the real client, not the proxy", async () => {
    const express = require("express");
    const app = express();
    app.set("trust proxy", parseTrustProxy("1"));
    app.get("/ip", (req, res) => res.json({ ip: req.ip }));
    const r = await request(app).get("/ip").set("X-Forwarded-For", "203.0.113.7");
    expect(r.body.ip).toBe("203.0.113.7");
  });
});
