/**
 * @file tests/routes/public-pages.test.js
 * @description What a node shows to the public and what only its operator sees.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const express = require("express");
const request = require("supertest");

const SRC = path.resolve(__dirname, "../../src");
const healthRoutes = require(path.join(SRC, "routes", "health"));
const metricsRoutes = require(path.join(SRC, "routes", "metrics"));
const statsRoutes = require(path.join(SRC, "routes", "stats"));
const { createStatsService } = require(path.join(SRC, "services", "stats-service"));
const { bootstrapAddrOf } = require("../../../scripts/founding-peers");
const { isOperator, shared } = require(path.join(SRC, "middleware", "operator-view"));

const TOKEN = "t".repeat(40);
const auth = { Authorization: `Bearer ${TOKEN}` };

function makeApp({ metricsToken = TOKEN, halted = false } = {}) {
  const calls = { stats: 0, sync: 0, byType: 0 };
  const config = { nodeId: "tip://node/self", nodeRegisteredId: "tip://node/self", nodeType: "full", nodeVersion: "2.11.1", region: "US", publicIp: "203.0.113.7", metricsToken };
  const dag = {
    count: () => 42, identityCount: () => 5, contentCount: () => 9,
    getTxsByType: () => { calls.byType++; return []; }, getAllNodes: () => [], getNode: () => null,
    getCommitsInRoundRange: () => [], getLatestCommit: () => null, isRevoked: () => false,
  };
  const consensus = { current: {
    stats: () => { calls.stats++; return {
      narwhal: { round: 7, running: true, joinState: "ready", quorum: 4, activeParticipants: 6, registeredNodes: 8, lastRoundAdvanceAt: "2026-12-28T00:00:00.000Z", byzantineForkHalt: null, mempoolSize: 3, arrivalDelay: { "tip://node/slow": { sumMs: 9 } } },
      heartbeat: { rtt: { "tip://node/slow": { lastMs: 700 } } }, mempool: { size: 3 },
    }; },
    isConsensusHalted: () => ({ halted, reason: "sub-quorum", staleMs: 5 }),
    getSyncStatus: () => { calls.sync++; return { self: { node_id: "tip://node/self" }, peers: [], in_sync: false }; },
    shadowDigest: () => ({ digest: "x" }),
  } };
  const network = { current: { peerId: "12D3KooWself", peerCount: () => 2, peers: () => ["12D3KooWpeerA", "12D3KooWpeerB"], multiaddrs: () => ["/ip4/203.0.113.7/tcp/4001"] } };
  const app = express();
  const health = healthRoutes.createRouter({ dag, scoring: {}, config, consensus, network });
  app.use(health); app.use("/v1", health);
  app.use("/v1", statsRoutes.createRouter({ dag, config, consensus, network, statsService: createStatsService({ dag, config, consensus, network }) }));
  return { app, calls };
}

const PRIVATE = ["12D3KooWpeer", "multiaddrs", "memory_mb", "uptime", "arrivalDelay", "rtt", "mempool", "node/slow", "staleMs"];

describe("public view", () => {
  test.each(["/health", "/v1/health", "/v1/stats", "/node/info"])("%s holds no internal detail", async (url) => {
    const res = await request(makeApp().app).get(url);
    expect(res.status).toBe(200);
    for (const s of PRIVATE) expect(res.text).not.toContain(s);
  });

  test("/health keeps what the plugin, the endpoint check and the status page read", async () => {
    const { body } = await request(makeApp().app).get("/health");
    expect(body).toMatchObject({ status: "ok", node_id: "tip://node/self", version: "2.11.1", dag_count: 42, peers: { connected: 2 }, consensus: { narwhal: { joinState: "ready", running: true, quorum: 4 }, halt: { halted: false } } });
  });

  test("/health gives the address a new node dials, and /node/info does not", async () => {
    const { app } = makeApp();
    const { body } = await request(app).get("/health");
    expect(body.p2p).toEqual({ bootstrap_addr: "/ip4/203.0.113.7/tcp/4001/p2p/12D3KooWself" });
    expect(bootstrapAddrOf(body)).toBe("/ip4/203.0.113.7/tcp/4001");
    expect((await request(app).get("/node/info")).text).not.toContain("203.0.113.7");
  });

  test("a halted node still answers 503", async () => {
    const res = await request(makeApp({ halted: true }).app).get("/health");
    expect(res.status).toBe(503);
    expect(res.body.status).toBe("halted");
  });

  test.each(["/node/peers", "/v1/node/peers", "/v1/stats/consensus", "/v1/debug/committee?round=5", "/v1/debug/history-digest?from=1&to=9", "/v1/debug/shadow-digest?from_wave=1&to_wave=9"])("%s is refused without the token and served with it", async (url) => {
    const { app } = makeApp();
    const no = await request(app).get(url);
    expect(no.status).toBe(401);
    expect(no.body.ok).toBe(false);
    expect((await request(app).get(url).set("Authorization", "Bearer wrong")).status).toBe(401);
    expect((await request(app).get(url).set(auth)).status).toBe(200);
  });

  test.each([["production", undefined, 401], ["production", TOKEN, 200], ["development", undefined, 200]])("/metrics in %s with token %s answers %i", async (mode, metricsToken, status) => {
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = mode;
    try {
      const app = express().use(metricsRoutes.createRouter({ dag: { count: () => 1 }, config: { nodeId: "tip://node/self", metricsToken }, consensus: { current: null }, network: { current: null } }));
      expect((await request(app).get("/metrics").set(metricsToken ? auth : {})).status).toBe(status);
    } finally { process.env.NODE_ENV = before; }
  });

  test("the operator's answers are not kept by a cache", async () => {
    const { app } = makeApp();
    for (const url of ["/health", "/v1/stats"]) expect((await request(app).get(url).set(auth)).headers["cache-control"]).toBe("no-store");
  });

  test("a forwarded or local address does not open the operator view", async () => {
    const res = await request(makeApp().app).get("/health").set("X-Forwarded-For", "127.0.0.1").set("Host", "localhost");
    expect(res.body.memory_mb).toBeUndefined();
  });

  test("the public answers are built once a second, however many ask", async () => {
    const { app, calls } = makeApp();
    for (let i = 0; i < 20; i++) { await request(app).get("/health"); await request(app).get("/v1/sync-status"); }
    expect(calls.stats).toBeLessThanOrEqual(2);
    expect(calls.sync).toBeLessThanOrEqual(2);
  });

  test("/node/info counts without reading every record", async () => {
    const { app, calls } = makeApp();
    const { body } = await request(app).get("/node/info");
    expect(body).toMatchObject({ identity_count: 5, content_count: 9 });
    expect(calls.byType).toBe(0);
  });
});

describe("operator view", () => {
  test("the token brings back the full /health and /stats", async () => {
    const { app } = makeApp();
    const h = (await request(app).get("/health").set(auth)).body;
    expect(h.memory_mb.rss).toBeGreaterThan(0);
    expect(h.p2p.bootstrap_addr).toContain("203.0.113.7");
    expect(h.consensus.heartbeat).toBeDefined();
    expect((await request(app).get("/v1/stats").set(auth)).body.memory_mb).toBeDefined();
    // the full answer never becomes the shared public one
    expect((await request(app).get("/health")).body.memory_mb).toBeUndefined();
  });

  test("with no token set: open in development, closed in production", () => {
    const was = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = "development"; expect(isOperator({ headers: {} }, {})).toBe(true);
      process.env.NODE_ENV = "production"; expect(isOperator({ headers: {} }, {})).toBe(false);
    } finally { process.env.NODE_ENV = was; }
  });
});

test("a build that throws is tried again, not remembered", () => {
  let n = 0; const get = shared(60_000, () => { if (n++ === 0) throw new Error("x"); return n; });
  expect(get).toThrow("x"); expect(get()).toBe(2); expect(get()).toBe(2);
});
