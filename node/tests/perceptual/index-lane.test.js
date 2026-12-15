"use strict";

const { createIndexLane } = require("../../src/perceptual/index-lane");

const tick = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

describe("index lane", () => {
  test("waits while the write queue is busy, then writes registrations one at a time in order", async () => {
    const st = { queue_depth: 50, oldest_pending_ms: 0 };
    const order = [];
    const dag = { persistenceStats: () => st, flush: async () => {} };
    const lane = createIndexLane({ dag, log: { warn: () => {} } });
    lane.enqueue("a", async () => { order.push("a-start"); await tick(5); order.push("a-end"); });
    lane.enqueue("b", async () => { order.push("b"); });
    await tick(80);
    expect(order).toEqual([]);
    expect(lane.pending()).toBe(1);
    st.queue_depth = 0;
    await tick(80);
    expect(order).toEqual(["a-start", "a-end", "b"]);
    expect(lane.pending()).toBe(0);
  });

  test("a failed write is logged and the lane goes on", async () => {
    const warned = [];
    const lane = createIndexLane({ dag: {}, log: { warn: (m) => warned.push(m) } });
    const done = [];
    lane.enqueue("bad", async () => { throw new Error("disk"); });
    lane.enqueue("good", async () => { done.push("good"); });
    await tick(20);
    expect(warned).toEqual([expect.stringContaining("bad")]);
    expect(done).toEqual(["good"]);
  });
});
