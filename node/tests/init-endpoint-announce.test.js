/**
 * @file tests/init-endpoint-announce.test.js
 * @description #350: a node announces TIP_API_ENDPOINT once it is ready and
 * keeps retrying until the chain shows it, instead of one try 15 s after boot.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const { initEndpointAnnounce } = require(path.resolve(__dirname, "../src/init-endpoint-announce"));

const NODE = "tip://node/abc";
const URL = "https://node.example.org";

function fixture({ row = null, ready = true, announce } = {}) {
  const state = { row, ready, calls: 0 };
  const dag = { getNode: (id) => (id === NODE ? state.row : null) };
  const governanceService = {
    announceConfiguredEndpoint: async () => {
      state.calls++;
      if (announce) return announce(state);
      return { api_endpoint: URL, confirmation: "proposed" };
    },
  };
  const h = initEndpointAnnounce({
    dag, governanceService,
    config: { apiEndpoint: URL, nodeRegisteredId: NODE },
    isReady: () => state.ready,
    firstDelayMs: 10, retryFirstMs: 100, retryMaxMs: 400,
  });
  return { state, h };
}

async function advance(ms) {
  await jest.advanceTimersByTimeAsync(ms);
}

beforeEach(() => jest.useFakeTimers());
afterEach(() => jest.useRealTimers());

describe("endpoint announce (#350)", () => {
  test("unconfigured node does nothing", () => {
    const h = initEndpointAnnounce({ dag: {}, governanceService: {}, config: {} });
    expect(h.done()).toBe(true);
  });

  test("node not ready: no attempt until it is", async () => {
    const { state, h } = fixture({ row: { api_endpoint: null }, ready: false });
    await advance(1000);
    expect(state.calls).toBe(0);
    state.ready = true;
    await advance(500);
    expect(state.calls).toBe(1);
    h.stop();
  });

  test("row missing at first, appears later: announces once it appears", async () => {
    const { state, h } = fixture({ row: null });
    await advance(200);
    expect(state.calls).toBe(0);
    state.row = { api_endpoint: null };
    await advance(500);
    expect(state.calls).toBe(1);
    h.stop();
  });

  test("probe fails, then succeeds: retries with backoff and announces", async () => {
    let fail = 2;
    const { state, h } = fixture({
      row: { api_endpoint: null },
      announce: (s) => {
        if (fail-- > 0) throw new Error("probe /health failed: ENOTFOUND");
        s.row = { api_endpoint: URL };
        return { api_endpoint: URL, confirmation: "proposed" };
      },
    });
    await advance(10);       // first try fails
    expect(state.calls).toBe(1);
    await advance(100);      // retry after 100 ms fails
    expect(state.calls).toBe(2);
    await advance(150);      // backoff doubled to 200 ms: not yet
    expect(state.calls).toBe(2);
    await advance(60);       // 200 ms reached: succeeds
    expect(state.calls).toBe(3);
    await advance(1000);     // row now matches: stops
    expect(h.done()).toBe(true);
    expect(state.calls).toBe(3);
  });

  test("endpoint already on chain: no announce, no retries", async () => {
    const { state, h } = fixture({ row: { api_endpoint: URL } });
    await advance(5000);
    expect(state.calls).toBe(0);
    expect(h.done()).toBe(true);
  });

  test("after a successful announce the timer stops once the row commits", async () => {
    const { state, h } = fixture({ row: { api_endpoint: null } });
    await advance(10);
    expect(state.calls).toBe(1);
    state.row = { api_endpoint: URL };
    await advance(100);
    expect(h.done()).toBe(true);
    await advance(5000);
    expect(state.calls).toBe(1);
  });

  test("backoff is capped", async () => {
    const { state, h } = fixture({ row: { api_endpoint: null }, announce: () => { throw new Error("down"); } });
    await advance(10 + 100 + 200 + 400 + 400 + 400);
    expect(state.calls).toBe(6);
    h.stop();
    await advance(5000);
    expect(state.calls).toBe(6);
  });
});
