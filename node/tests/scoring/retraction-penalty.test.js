"use strict";

// Retraction penalty 10 (founder, 2026-11-28). The value lives in code, not
// genesis: genesis keeps its founding -50, the node applies -10 to new
// retractions, and GET /v1/constants reports -10 so VP shows the real cost.

const path = require("path");
const express = require("express");
const request = require("supertest");

const SHARED = path.resolve(__dirname, "../../../shared");
const PC = require(SHARED + "/protocol-constants");
const { RETRACTION_PENALTY } = require(SHARED + "/constants");
const { getGenesisPayload } = require("../../src/genesis");
const { createRouter } = require("../../src/routes/health");

describe("retraction penalty", () => {
  test("new retractions cost 10 points", () => {
    expect(RETRACTION_PENALTY.DELTA).toBe(-10);
    expect(PC.SCORE_EVENTS.CONTENT_RETRACTION.delta).toBe(-10);
  });

  test("genesis is untouched: it still records the founding -50", () => {
    expect(getGenesisPayload().protocol_constants.penalties.retraction).toBe(-50);
    expect(PC.get().penalties.retraction).toBe(-50);
  });

  test("effective() lays the code value over a clone and names the override", () => {
    const eff = PC.effective();
    expect(eff.penalties.retraction).toBe(-10);
    expect(eff.genesis_overrides).toEqual({
      "penalties.retraction": { genesis: -50, value: -10 },
    });
    // Every other penalty is the genesis value, unchanged.
    const { retraction: _g, ...genesisRest } = PC.get().penalties;
    const { retraction: _e, ...effRest } = eff.penalties;
    expect(effRest).toEqual(genesisRest);
    // The frozen genesis instance never changes.
    expect(PC.get().penalties.retraction).toBe(-50);
    expect(Object.isFrozen(PC.get().penalties)).toBe(true);
  });

  test("GET /constants reports 10, with the genesis value alongside", async () => {
    const app = express();
    app.use(createRouter({ dag: { count: () => 0 }, config: { mediaLimits: { max_text_bytes: 1 } } }));
    const res = await request(app).get("/constants");
    expect(res.status).toBe(200);
    expect(res.body.penalties.retraction).toBe(-10);
    expect(res.body.genesis_overrides["penalties.retraction"]).toEqual({ genesis: -50, value: -10 });
    expect(res.body.media_limits).toEqual({ max_text_bytes: 1 });
    expect(res.body.penalties.device_compromise).toBe(PC.get().penalties.device_compromise);
  });
});
