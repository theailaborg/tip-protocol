"use strict";

const { errorHandler } = require("../../src/middleware/error-handler");
const { createTxSubmitter } = require("../../src/services/helpers");

// The error handler's answer to what submitTx throws for `reason`, without a network round trip.
function answerFor(reason) {
  const { submitTx } = createTxSubmitter({ current: { addTx: () => ({ added: false, reason }) } });
  let thrown;
  try { submitTx({ tx_id: "t" }); } catch (err) { thrown = err; }
  const res = {
    headers: {}, statusCode: 200, body: null, headersSent: false,
    set(k, v) { this.headers[k.toLowerCase()] = v; return this; },
    status(c) { this.statusCode = c; return this; },
    json(b) { this.body = b; return this; },
  };
  errorHandler(thrown, { method: "POST", path: "/v1/content/register", headers: {}, id: "rid" }, res, () => {});
  return res;
}

describe("a busy node's 503", () => {
  test.each(["persistence_backpressure", "mempool_full"])("%s carries its code, details.retry_after and a Retry-After header", (reason) => {
    const res = answerFor(reason);
    expect(res.statusCode).toBe(503);
    expect(res.headers["retry-after"]).toBe("5");
    expect(res.body.error).toMatchObject({ message: `Transaction not accepted: ${reason}`, code: reason, details: { retry_after: 5 } });
  });

  test("a refusal that is not about load keeps the generic code and no Retry-After", () => {
    const res = answerFor("tombstoned");
    expect(res.statusCode).toBe(503);
    expect(res.headers["retry-after"]).toBeUndefined();
    expect(res.body.error.code).not.toBe("tombstoned");
    expect(res.body.error.details).toBeUndefined();
  });
});
