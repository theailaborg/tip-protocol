/**
 * @file tests/routes/oversight-route.test.js
 * @description GET /v1/oversight is always behind TIP_OVERSIGHT_TOKEN: 403
 * when the node has none, 401 without the right bearer, the snapshot with it,
 * and never cached.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const express = require("express");
const request = require("supertest");

const SRC = path.resolve(__dirname, "../../src");
const oversightRoutes = require(path.join(SRC, "routes", "oversight"));
const { toIso } = require(path.resolve(__dirname, "../../../shared/time"));

function makeApp(oversightToken) {
  const app = express();
  const oversightService = { snapshot: jest.fn(() => ({ totals: { juries_open: 2 } })) };
  app.use("/v1", oversightRoutes.createRouter({ oversightService, config: oversightToken ? { oversightToken } : {} }));
  return { app, oversightService };
}

describe("GET /v1/oversight", () => {
  test("403 not_configured when the node has no token", async () => {
    const { app, oversightService } = makeApp(null);
    const res = await request(app).get("/v1/oversight").set("Authorization", "Bearer anything");
    expect(res.status).toBe(403);
    expect(res.body.code).toBe("not_configured");
    expect(oversightService.snapshot).not.toHaveBeenCalled();
  });

  test("401 without a bearer, or with the wrong one", async () => {
    const { app, oversightService } = makeApp("s3cret-token");
    expect((await request(app).get("/v1/oversight")).status).toBe(401);
    expect((await request(app).get("/v1/oversight").set("Authorization", "Bearer s3cret")).status).toBe(401);
    expect((await request(app).get("/v1/oversight").set("Authorization", "s3cret-token")).status).toBe(401);
    expect(oversightService.snapshot).not.toHaveBeenCalled();
  });

  test("200 with the snapshot for the right bearer, never cached", async () => {
    const { app } = makeApp("s3cret-token");
    const res = await request(app).get("/v1/oversight").set("Authorization", "Bearer s3cret-token");
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ totals: { juries_open: 2 } });
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  test("on the wire, timestamps become ISO 8601 and durations stay numbers (the VP converts back)", async () => {
    const { createTimestampFormat } = require(path.join(SRC, "middleware", "timestamp-format"));
    const app = express();
    app.use(createTimestampFormat({ outgoing: true }));
    const at = 1796742801804;
    const oversightService = { snapshot: () => ({ generated_at_ms: at, reviews: { assigned: [{ triggered_at_ms: at, age_ms: 3600000, remaining_ms: -60000, auto_recuse_at_ms: at }] }, juries: [{ commit_deadline_ms: at, next_deadline_ms: null }] }) };
    app.use("/v1", oversightRoutes.createRouter({ oversightService, config: { oversightToken: "t" } }));
    const res = await request(app).get("/v1/oversight").set("Authorization", "Bearer t");
    const row = res.body.reviews.assigned[0];
    expect(res.body.generated_at_ms).toBe(toIso(at));
    expect(row.triggered_at_ms).toBe(toIso(at));
    expect(row.age_ms).toBe(3600000);
    expect(row.remaining_ms).toBe(-60000);
    expect(res.body.juries[0].commit_deadline_ms).toBe(toIso(at));
  });
});
