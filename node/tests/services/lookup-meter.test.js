/**
 * @file tests/services/lookup-meter.test.js
 * @description The node-local lookup meter: counts by type, record owner and
 * API key per UTC day, rolls over at midnight UTC, caps distinct owners and
 * keys, saves to and restores from <dataDir>/lookup-meter.json, and feeds the
 * tip_lookups_total series and GET /metrics/lookups.
 */
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const request = require("supertest");

const SRC = path.resolve(__dirname, "../../src");
const { createLookupMeter, LOOKUP_TYPES } = require(path.join(SRC, "services", "lookup-meter"));
const metricsRoutes = require(path.join(SRC, "routes", "metrics"));
const identityRoutes = require(path.join(SRC, "routes", "identity"));
const contentRoutes = require(path.join(SRC, "routes", "content"));

const A = "tip://id/US-0123456789abcdef";
const B = "tip://id/GB-fedcba9876543210";
const NOV_30 = Date.UTC(2026, 10, 30, 12, 0, 0);
const DEC_1 = Date.UTC(2026, 11, 1, 0, 0, 0);

let tmp;
beforeEach(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tip-lookup-meter-")); });
afterEach(() => { fs.rmSync(tmp, { recursive: true, force: true }); });

describe("counting", () => {
  test("by type, owner and key; unknown types and malformed owners or keys only count the total", () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    expect(LOOKUP_TYPES).toEqual(["tipid", "ctid", "similar", "history", "content_lookup"]);
    m.record("tipid", { issuer: A, keyId: "key_1" });
    m.record("tipid", { issuer: A });
    m.record("ctid", { issuer: B, keyId: "key_1" });
    m.record("ctid", { issuer: "not a tip id", keyId: "bad key!" });
    m.record("ctid", {});
    m.record("nonsense", { issuer: A });
    const s = m.snapshot().current;
    expect(s.day).toBe("2026-11-30");
    expect(s.totals).toEqual({ tipid: 2, ctid: 3, similar: 0, history: 0, content_lookup: 0 });
    expect(s.by_issuer.tipid).toEqual({ [A]: 2 });
    expect(s.by_issuer.ctid).toEqual({ [B]: 1 });
    expect(s.by_key.tipid).toEqual({ key_1: 1 });
    expect(s.by_key.ctid).toEqual({ key_1: 1 });
    expect(m.totalsSinceStart()).toEqual({ tipid: 2, ctid: 3, similar: 0, history: 0, content_lookup: 0 });
  });

  test("a new UTC day starts fresh and keeps yesterday", () => {
    let t = NOV_30;
    const m = createLookupMeter({ now: () => t });
    m.record("tipid", { issuer: A });
    t = DEC_1;
    m.record("tipid", { issuer: B });
    const s = m.snapshot();
    expect(s.current).toMatchObject({ day: "2026-12-01", totals: { tipid: 1 }, by_issuer: { tipid: { [B]: 1 } } });
    expect(s.previous).toMatchObject({ day: "2026-11-30", totals: { tipid: 1 }, by_issuer: { tipid: { [A]: 1 } } });
    expect(m.totalsSinceStart().tipid).toBe(2);
  });

  test("beyond maxPerType distinct owners, new ones count under other", () => {
    const m = createLookupMeter({ now: () => NOV_30, maxPerType: 2 });
    m.record("ctid", { issuer: "tip://id/US-1" });
    m.record("ctid", { issuer: "tip://id/US-2" });
    m.record("ctid", { issuer: "tip://id/US-3" });
    m.record("ctid", { issuer: "tip://id/US-1" });
    expect(m.snapshot().current.by_issuer.ctid).toEqual({ "tip://id/US-1": 2, "tip://id/US-2": 1, other: 1 });
  });
});

describe("saving and restoring", () => {
  test("a flush is restored on the same day after a restart", () => {
    const m = createLookupMeter({ dataDir: tmp, now: () => NOV_30 });
    m.record("history", { issuer: A, keyId: "k" });
    expect(m.flush()).toBe(true);
    const again = createLookupMeter({ dataDir: tmp, now: () => NOV_30 });
    expect(again.snapshot().current).toMatchObject({ day: "2026-11-30", totals: { history: 1 }, by_key: { history: { k: 1 } } });
    expect(again.totalsSinceStart().history).toBe(0);
  });

  test("a save from an earlier day comes back as yesterday", () => {
    const m = createLookupMeter({ dataDir: tmp, now: () => NOV_30 });
    m.record("tipid", { issuer: A });
    m.flush();
    const next = createLookupMeter({ dataDir: tmp, now: () => DEC_1 });
    const s = next.snapshot();
    expect(s.current.totals.tipid).toBe(0);
    expect(s.previous).toMatchObject({ day: "2026-11-30", totals: { tipid: 1 } });
  });

  test("a damaged file is ignored, and no dataDir means no file", () => {
    fs.writeFileSync(path.join(tmp, "lookup-meter.json"), "{not json");
    const warn = jest.fn();
    const m = createLookupMeter({ dataDir: tmp, now: () => NOV_30, log: { warn } });
    expect(m.snapshot().current.totals.tipid).toBe(0);
    expect(warn).toHaveBeenCalled();
    const memOnly = createLookupMeter({ now: () => NOV_30 });
    expect(memOnly.flush()).toBe(false);
  });

  // A Docker bind mount owned by root is not writable by the node's user.
  const asRoot = typeof process.getuid === "function" && process.getuid() === 0;
  (asRoot ? test.skip : test)("a folder it cannot write warns once, keeps counting, and recovers", () => {
    const dir = path.join(tmp, "data");
    fs.mkdirSync(dir, { mode: 0o500 });
    const warn = jest.fn();
    const info = jest.fn();
    const m = createLookupMeter({ dataDir: dir, now: () => NOV_30, log: { warn, info } });
    m.record("tipid", { issuer: A });
    expect(m.flush()).toBe(false);
    expect(m.flush()).toBe(false);
    expect(m.flush()).toBe(false);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toMatch(/must be writable/);
    expect(m.snapshot().current.totals.tipid).toBe(1);

    fs.chmodSync(dir, 0o700);
    expect(m.flush()).toBe(true);
    expect(info).toHaveBeenCalledTimes(1);
    const back = createLookupMeter({ dataDir: dir, now: () => NOV_30 });
    expect(back.snapshot().current.by_issuer.tipid).toEqual({ [A]: 1 });
  });

  test("hostile values in the file never become counts", () => {
    fs.writeFileSync(path.join(tmp, "lookup-meter.json"), JSON.stringify({
      current: { day: "2026-11-30", totals: { tipid: -5, ctid: "x", similar: 1.5, history: 3 },
        by_issuer: { tipid: { [A]: -1, [B]: 2, ["x".repeat(200)]: 9 } }, by_key: {} },
    }));
    const s = createLookupMeter({ dataDir: tmp, now: () => NOV_30 }).snapshot().current;
    expect(s.totals).toEqual({ tipid: 0, ctid: 0, similar: 0, history: 3, content_lookup: 0 });
    expect(s.by_issuer.tipid).toEqual({ [B]: 2 });
  });
});

describe("what each lookup route records", () => {
  function appWith(meter, { identity = {}, content = {} } = {}) {
    const app = express();
    app.use(express.json());
    app.use("/v1", identityRoutes.createRouter({
      identityService: {
        resolve: (id) => { if (id === B) { const e = new Error("nf"); e.status = 404; throw e; } return { tip_id: id }; },
        getHistory: (id) => ({ tip_id: id, history: [] }),
        getActivity: (id) => ({ tip_id: id, items: [] }),
        ...identity,
      },
      profileService: {}, keyService: {}, orgMemberService: {}, lookupMeter: meter,
    }));
    app.use("/v1", contentRoutes.createRouter({
      contentService: {
        resolve: async (ctid) => ({ ctid, author_tip_id: A, signer_tip_id: B, publisher: { tip_id: B } }),
        findSimilar: async (ctid) => ({ ctid, count: 0, similar: [] }),
        ownerOf: () => A,
        ...content,
      },
      lookupMeter: meter,
    }));
    app.use((err, req, res, _next) => res.status(err.status || 500).json({ error: err.message }));
    return app;
  }

  test("TIP-ID resolve counts its owner; a miss counts the total only", async () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    const app = appWith(m);
    expect((await request(app).get(`/v1/identity/${encodeURIComponent(A)}`)).status).toBe(200);
    expect((await request(app).get(`/v1/identity/${encodeURIComponent(B)}`)).status).toBe(404);
    const s = m.snapshot().current;
    expect(s.totals.tipid).toBe(2);
    expect(s.by_issuer.tipid).toEqual({ [A]: 1 });
  });

  test("history and activity count as history", async () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    const app = appWith(m);
    await request(app).get(`/v1/identity/${encodeURIComponent(A)}/history`);
    await request(app).get(`/v1/identity/${encodeURIComponent(A)}/activity`);
    expect(m.snapshot().current).toMatchObject({ totals: { history: 2 }, by_issuer: { history: { [A]: 2 } } });
  });

  test("a CTID resolve counts its publisher; include=similar also counts a similar search", async () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    const app = appWith(m);
    const ctid = encodeURIComponent("tip://c/OH-0123456789abcd-e2e2");
    expect((await request(app).get(`/v1/content/${ctid}`)).status).toBe(200);
    expect((await request(app).get(`/v1/content/${ctid}?include=similar`)).status).toBe(200);
    const s = m.snapshot().current;
    expect(s.totals).toMatchObject({ ctid: 2, similar: 1 });
    expect(s.by_issuer.ctid).toEqual({ [B]: 2 });
    expect(s.by_issuer.similar).toEqual({ [B]: 1 });
  });

  test("a similar search counts the queried record's owner", async () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    const app = appWith(m);
    await request(app).get(`/v1/content/${encodeURIComponent("tip://c/OH-0123456789abcd-e2e2")}/similar`);
    expect(m.snapshot().current).toMatchObject({ totals: { similar: 1 }, by_issuer: { similar: { [A]: 1 } } });
  });

  test("an API key id set by the key middleware is counted", async () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    const app = express();
    app.use((req, _res, next) => { req.tipApiKey = { id: "key_abc" }; next(); });
    app.use(appWith(m));
    await request(app).get(`/v1/identity/${encodeURIComponent(A)}`);
    expect(m.snapshot().current.by_key.tipid).toEqual({ key_abc: 1 });
  });

  test("routes without a meter behave exactly as before", async () => {
    const app = appWith(null);
    const r = await request(app).get(`/v1/identity/${encodeURIComponent(A)}`);
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ tip_id: A });
  });
});

describe("metrics endpoints", () => {
  function metricsApp(meter, metricsToken) {
    const app = express();
    app.use(metricsRoutes.createRouter({
      dag: { count: () => 0, certificateCount: () => 0 },
      config: { nodeId: "tip://node/self", nodeRegisteredId: "tip://node/self", ...(metricsToken ? { metricsToken } : {}) },
      consensus: { current: null }, network: { current: null }, lookupMeter: meter,
    }));
    return app;
  }

  test("/metrics carries tip_lookups_total per type", async () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    m.record("ctid", { issuer: A });
    m.record("ctid", { issuer: A });
    const r = await request(metricsApp(m)).get("/metrics");
    expect(r.status).toBe(200);
    expect(r.text).toContain("# TYPE tip_lookups_total counter");
    expect(r.text).toMatch(/tip_lookups_total\{type="ctid"[^}]*\} 2/);
    expect(r.text).not.toContain(A);
  });

  test("/metrics/lookups needs the metrics token, and refuses when none is set", async () => {
    const m = createLookupMeter({ now: () => NOV_30 });
    m.record("tipid", { issuer: A, keyId: "k" });
    expect((await request(metricsApp(m)).get("/metrics/lookups")).status).toBe(403);
    const app = metricsApp(m, "s3cret");
    expect((await request(app).get("/metrics/lookups")).status).toBe(401);
    expect((await request(app).get("/metrics/lookups").set("Authorization", "Bearer wrong")).status).toBe(401);
    const ok = await request(app).get("/metrics/lookups").set("Authorization", "Bearer s3cret");
    expect(ok.status).toBe(200);
    expect(ok.headers["cache-control"]).toBe("no-store");
    expect(ok.body.current).toMatchObject({ day: "2026-11-30", by_issuer: { tipid: { [A]: 1 } }, by_key: { tipid: { k: 1 } } });
  });
});
