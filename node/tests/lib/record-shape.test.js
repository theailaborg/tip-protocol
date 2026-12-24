/**
 * @file tests/lib/record-shape.test.js
 * @description A request body or a record that nests too deep, or holds a number
 * that is not finite, is refused at the door, the same on every machine.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const request = require("supertest");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { MAX_NESTING, MAX_BODY_NESTING, valueProblem } = require(path.join(SRC, "lib", "record-shape"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createApp } = require(path.join(SRC, "api"));

const text = (n, obj) => (obj ? '{"d":'.repeat(n) + "1" + "}".repeat(n) : "[".repeat(n) + "]".repeat(n));

test.each([[true], [false]])("the limit is exact, for objects %p", (obj) => {
  expect(valueProblem(JSON.parse(text(MAX_NESTING, obj)))).toBeNull();
  expect(valueProblem(JSON.parse(text(MAX_NESTING + 1, obj)))).toContain("nests deeper");
  expect(valueProblem(JSON.parse(text(300_000, obj)))).toContain("nests deeper");
});

test("only numbers JSON can write back pass, wherever they are", () => {
  expect(valueProblem(JSON.parse('{"a":[1,-0,1e308,null,"1e400",true]}'))).toBeNull();
  for (const s of ["1e400", "[1,-1e400]", '{"a":{"b":[{"c":1e400}]}}']) expect(valueProblem(JSON.parse(s))).toContain("not finite");
  for (const v of [undefined, null, "", 0, {}, []]) expect(valueProblem(v)).toBeNull();
});

test("the API answers 400 before any handler, on both body parsers", async () => {
  await initCrypto();
  const kp = generateMLDSAKeypair();
  const config = {
    nodeId: "test-node-shape", nodeRegisteredId: "test-node-shape", nodeVersion: "test", nodeType: "full", region: "US",
    publicUrl: "http://localhost:4000", peers: [], chainId: "tip-testnet", corsOrigins: "*",
    nodePrivateKey: kp.privateKey, nodePublicKey: kp.publicKey, rateLimitWindow: 60_000, rateLimitMax: 1000,
    apiKeyRateLimitMax: 6000, lookupRateLimitMax: 100, mediaLimits: require(path.join(SHARED, "constants")).MEDIA_LIMITS,
  };
  const dag = initDAG({ dbPath: ":memory:" });
  const app = createApp({ dag, scoring: initScoring(dag, config), config });
  const send = (url, body) => request(app).post(url).set("Content-Type", "application/json").send(body);
  for (const url of ["/v1/content/register", "/v1/content/lookup"]) {
    for (const extras of [text(MAX_BODY_NESTING, true), text(5000, true), text(5000, false), "1e400"]) {
      const r = await send(url, `{"extras":${extras}}`);
      expect([r.status, r.body.error.code]).toEqual([400, "body_shape_invalid"]);
    }
    const ok = await send(url, `{"extras":${text(MAX_BODY_NESTING - 1, true)}}`);
    expect(ok.body.error.code).not.toBe("body_shape_invalid");
  }
});
