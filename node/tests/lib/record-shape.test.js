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
const { initCrypto, generateMLDSAKeypair, shake256 } = require(path.join(SHARED, "crypto"));
const { MAX_NESTING, MAX_BODY_NESTING, valueProblem, recordShapeProblem, parsePeerJson } = require(path.join(SRC, "lib", "record-shape"));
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

describe("what a peer sent", () => {
  const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
  const { serializeBatch, deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
  const NINES = "9".repeat(400);

  test.each(["1e999", "-1e999", "1E+999", "0.001e400", "1e00000999", NINES, `-${NINES}`, `1${"0".repeat(250)}e99`])("a number too large to hold reads as null: %s", (n) => {
    expect(JSON.parse(`[${n}]`)[0] ** 2).toBe(Infinity);
    expect(parsePeerJson(`{"a":[${n},{"b":${n}}]}`)).toEqual({ a: [null, { b: null }] });
  });

  test("everything else reads as JSON.parse reads it", () => {
    for (const t of ["1e308", "-1e-999", "1e-400", `"${NINES}"`, '"1e999"', '{"__proto__":{"a":1},"b":1e300}', "[]", "null", "0.1"]) {
      expect(JSON.stringify(parsePeerJson(t))).toBe(JSON.stringify(JSON.parse(t)));
    }
    expect(() => parsePeerJson("{")).toThrow();
  });

  test("how deep a value nests does not matter, with or without such a number", () => {
    const deep = (n) => `${'{"d":'.repeat(300_000)}${n}${"}".repeat(300_000)}`;
    for (const [n, want] of [["1", 1], ["1e999", null]]) {
      let v = parsePeerJson(deep(n));
      while (v !== null && typeof v === "object") v = v.d;
      expect(v).toBe(want);
    }
  });

  test("a batch reads the same first hand and passed on", async () => {
    await loadTypes();
    const data = ['{"tier":1e999,"n":[-1e999]}', "null", "0", '""', "false", "{", "[1]", "7", '{"a":"\\ud83d"}'];
    const wire = { round: 1, authorNodeId: "n", signature: Buffer.from("aa", "hex"), hash: Buffer.from("bb", "hex"),
      txs: data.map((d, i) => ({ txId: `t${i}`, txType: "X", timestamp: 1, prev: [], data: Buffer.from(d), signature: Buffer.from("cc", "hex") })) };
    const first = deserializeBatch(decode("Batch", encode("Batch", wire)));
    const passedOn = deserializeBatch(decode("Batch", encode("Batch", serializeBatch(first))));
    expect(passedOn).toEqual(first);
    expect(first.txs[0].data).toEqual({ tier: null, n: [null] });
  });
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

describe("fields with a column of their own", () => {
  const odd = ["a\u0000b", "cut \ud83d"];
  const fields = ["profile_url", "handle", "creator_name", "decision_note", "recusal_reason"];
  test("a record is refused when one cannot be stored", () => {
    for (const f of fields) {
      for (const v of odd) expect(recordShapeProblem({ data: { [f]: v } })).toBe(`${f} holds a character that cannot be stored`);
      for (const v of ["plain \ud83d\ude00", "", null, undefined]) expect(recordShapeProblem({ data: { [f]: v } })).toBeNull();
    }
    expect(recordShapeProblem({ data: { handle: 5 } })).toBe("handle must be text");
    expect(recordShapeProblem({ data: { content_type_hint: "h".repeat(17) } })).toBe("content_type_hint is longer than 16 characters");
    // Everything else is kept as JSON, which can hold any string.
    expect(recordShapeProblem({ data: { extras: { note: odd[0] }, content: odd[1] } })).toBeNull();
    expect(recordShapeProblem({ data: { handle: "h".repeat(255), profile_url: "u".repeat(2048) } })).toBeNull();
    expect(recordShapeProblem({ data: { handle: "h".repeat(256) } })).toBe("handle is longer than 255 characters");
    for (const v of [null, {}, { data: null }, { data: "x" }]) expect(recordShapeProblem(v)).toBeNull();
  });

  test("a refusal that cannot change is answered with 400, a passing one with 503", () => {
    const { createTxSubmitter } = require(path.join(SRC, "services", "helpers"));
    const status = (reason) => {
      const { submitTx, submitBatch } = createTxSubmitter({ current: { addTx: () => ({ added: false, reason }), mempool: { remove() {} } } });
      return [() => submitTx({ tx_id: "a" }), () => submitBatch([{ tx_id: "a" }])].map((f) => { try { return f(); } catch (e) { return e.status; } });
    };
    expect(status("record_shape_invalid")).toEqual([400, 400]);
    expect(status("persistence_backpressure")).toEqual([503, 503]);
  });

  test("every request that carries one says so with a 400", () => {
    const S = (n) => require(path.join(SRC, "schemas", n));
    const review = { review_id: "r", reviewer_tip_id: "tip://id/US-1", signature: "aa", suggested_origin: "AG" };
    const cases = [
      ["prescan-review-dismissed", "decision_note", review], ["prescan-review-confirmed", "decision_note", review],
      ["prescan-review-recused", "recusal_reason", review],
      ["link-platform", "profile_url", { tip_id: "tip://id/US-1", platform: "github", claim_signature: "aa", claimed_at: 1767225600000 }, "https://github.com/a#"],
      ["link-platform", "vp_oauth_handle", { tip_id: "tip://id/US-1", platform: "github", profile_url: "https://github.com/a", claim_signature: "aa", claimed_at: 1767225600000 }],
    ];
    for (const [schema, field, body, head = ""] of cases) {
      for (const v of odd) {
        let err;
        try { S(schema).validateRequest({ ...body, [field]: head + v }, { dag: initDAG({ dbPath: ":memory:" }) }); } catch (e) { err = e; }
        expect([schema, err.status, err.code]).toEqual([schema, 400, `${field.replace("vp_oauth_", "")}_invalid`]);
      }
    }
    const { isAcceptedMime } = S("media-upload");
    expect([isAcceptedMime("image/png"), isAcceptedMime("image/" + "p".repeat(122)), isAcceptedMime("image/" + "p".repeat(123))]).toEqual([true, true, false]);
  });
});

describe("a fingerprint envelope", () => {
  const zlib = require("zlib");
  const schema = require(path.join(SRC, "schemas", "content-register"));
  const env = (json) => ({ profile: "cf-fingerprints-1", encoding: "gzip+base64", data: zlib.gzipSync(json).toString("base64") });
  const code = (json) => { try { schema.openFingerprints(env(json), shake256(json)); return "ok"; } catch (e) { return [e.status, e.code]; } };
  test("unpacks to at most 64 MB, and its items keep to the nesting limit", () => {
    expect(code("[" + " ".repeat(64 * 1024 * 1024 - 2) + "]")).toEqual([400, "fingerprints_empty"]);
    expect(code("[" + " ".repeat(64 * 1024 * 1024 - 1) + "]")).toEqual([413, "fingerprints_too_large"]);
    expect(code(text(5000, false))).toEqual([400, "fingerprints_items_invalid"]);
    expect(() => schema.openFingerprints({ encoding: "gzip+base64", data: "bm90IGd6aXA=" }, "")).toThrow(expect.objectContaining({ code: "fingerprints_decode_failed" }));
  });
});

test("a record refused for its shape is the caller's to fix (400), a full mempool is not (503)", () => {
  const { createTxSubmitter } = require("../../src/services/helpers");
  const status = (reason) => {
    const { submitTx, submitBatch } = createTxSubmitter({ current: { addTx: () => ({ added: false, reason }) } });
    return [() => submitTx({ tx_id: "a" }), () => submitBatch([{ tx_id: "a" }])].map((f) => { try { f(); } catch (e) { return e.status; } });
  };
  expect(status("record_shape_invalid")).toEqual([400, 400]);
  expect(status("mempool_full")).toEqual([503, 503]);
});
