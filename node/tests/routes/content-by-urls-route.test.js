/**
 * @file tests/routes/content-by-urls-route.test.js
 * @description POST /v1/content/by-urls over HTTP, through the real router,
 * service and store: per URL, the same rows GET /v1/content?url= returns.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const request = require("supertest");

const SRC = path.resolve(__dirname, "../../src");
const { initDAG } = require(path.join(SRC, "dag"));
const contentRoutes = require(path.join(SRC, "routes", "content"));
const { createContentService } = require(path.join(SRC, "services", "content-service"));
const { errorHandler } = require(path.join(SRC, "middleware", "error-handler"));
const { CONTENT_BY_URLS } = require(path.join(SRC, "..", "..", "shared", "constants"));

const ME = "tip://id/US-5ec7105f0b1a9e21";
const OTHER = "tip://id/GB-0123456789abcdef";
const T0 = Date.UTC(2026, 11, 1);
const SITE = "https://example.com";
const hex = (n) => n.toString(16).padStart(14, "0");

function rec(i, urls, { author = ME, status = "registered", at = T0 + i * 1000 } = {}) {
  return {
    ctid: `tip://c/OH-${hex(i)}-9e21`, origin_code: "OH", content_hash: "00".repeat(32),
    author_tip_id: author, signer_tip_id: author, authors: [], attribution_mode: "self",
    extras: {}, cna_version: "CNA-2.2", status, registered_at: at, registered_urls: urls, media: [],
  };
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "by-urls-"));
afterAll(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

describe.each([
  ["memory", () => initDAG({ dbPath: ":memory:" })],
  ["sqlite", () => initDAG({ dbPath: path.join(tmpDir, "by-urls.db") })],
])("POST /v1/content/by-urls (%s store)", (_name, makeDag) => {
  let app, dag;
  beforeAll(() => {
    dag = makeDag();
    dag.saveContent(rec(1, [`${SITE}/a`]));
    dag.saveContent(rec(2, [`${SITE}/b`, `${SITE}/c`]));
    dag.saveContent(rec(3, [`${SITE}/d`], { status: "retracted" }));
    dag.saveContent(rec(4, [`${SITE}/d`], { author: OTHER }));
    dag.saveContent(rec(5, [`${SITE}/a-longer`]));
    const contentService = createContentService({
      dag, scoring: { getScore: () => ({ score: 0, tier: { name: "x" } }) }, config: {}, submitTx: () => {},
    });
    app = express();
    app.use(express.json());
    app.use("/v1", contentRoutes.createRouter({ contentService }));
    app.use(errorHandler);
  });

  const post = (body) => request(app).post("/v1/content/by-urls").send(body);
  const one = (url) => request(app).get("/v1/content?url=" + encodeURIComponent(url));

  test("each URL gets exactly the rows GET ?url= returns, in request order", async () => {
    const urls = [`${SITE}/d`, `${SITE}/nope`, `${SITE}/a`, `${SITE}/c`, `${SITE}/b`];
    const res = await post({ urls });
    expect(res.status).toBe(200);
    expect(res.body.results.map((r) => r.url)).toEqual(urls);
    for (const r of res.body.results) expect(r.items).toEqual((await one(r.url)).body.items);
    expect(res.body.results[0].items.map((x) => x.status)).toEqual(["registered", "retracted"]);
    expect(res.body.results[1].items).toEqual([]);
  });

  test("a record registering two of the URLs is listed under each", async () => {
    const res = await post({ urls: [`${SITE}/b`, `${SITE}/c`] });
    expect(res.body.results.map((r) => r.items.map((x) => x.ctid))).toEqual([[rec(2).ctid], [rec(2).ctid]]);
  });

  test("matches are exact: no prefix, no case folding", async () => {
    const res = await post({ urls: [`${SITE}/a`, `${SITE}/A`, `${SITE}/a-long`] });
    expect(res.body.results.map((r) => r.items.map((x) => x.ctid))).toEqual([[rec(1).ctid], [], []]);
  });

  test("a URL sent twice is answered once", async () => {
    const res = await post({ urls: [`${SITE}/a`, `${SITE}/a`] });
    expect(res.body.results).toHaveLength(1);
  });

  test.each([
    ["no body", undefined, "urls_invalid"],
    ["not an array", { urls: `${SITE}/a` }, "urls_invalid"],
    ["empty", { urls: [] }, "urls_invalid"],
    ["too many", { urls: Array.from({ length: CONTENT_BY_URLS.MAX_URLS + 1 }, (_, i) => `${SITE}/${i}`) }, "urls_invalid"],
    ["a non-string", { urls: [`${SITE}/a`, 7] }, "url_invalid"],
    ["not http(s)", { urls: ["ftp://example.com/a"] }, "url_invalid"],
    ["too long", { urls: [`${SITE}/${"x".repeat(2048)}`] }, "url_invalid"],
  ])("refuses %s with a 400", async (_label, body, code) => {
    const res = await post(body);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe(code);
  });
});

test("more records than one answer holds is a 422, never a cut list", async () => {
  const dag = initDAG({ dbPath: ":memory:" });
  for (let i = 0; i <= CONTENT_BY_URLS.MAX_ROWS; i++) dag.saveContent(rec(100 + i, [`${SITE}/busy`], { status: "retracted" }));
  const contentService = createContentService({
    dag, scoring: { getScore: () => ({ score: 0, tier: { name: "x" } }) }, config: {}, submitTx: () => {},
  });
  const app = express();
  app.use(express.json());
  app.use("/v1", contentRoutes.createRouter({ contentService }));
  app.use(errorHandler);
  const res = await request(app).post("/v1/content/by-urls").send({ urls: [`${SITE}/busy`] });
  expect(res.status).toBe(422);
  expect(res.body.error.code).toBe("too_many_records");
});
