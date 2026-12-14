/**
 * @file tests/vp-recovery-handover.test.js
 * @description register-org.js hands the new organization key file and its 12
 * recovery words to the VP. The body carries exactly the agreed fields, its
 * signature verifies with the VP's public key (the standard body recipe), any
 * change breaks it, and the POST goes to the right path over a safe transport,
 * with refusals surfaced, never swallowed.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const http = require("http");

const SHARED = path.resolve(__dirname, "../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { generatePhrase } = require(path.join(SHARED, "key-file"));
const { nowMs } = require(path.join(SHARED, "time"));
const { verifyPayload } = require(path.resolve(__dirname, "../src/schemas/_common"));
const handover = require(path.resolve(__dirname, "../../scripts/vp-recovery-handover"));

let vpKp;
let words;
beforeAll(async () => {
  await initCrypto();
  vpKp = generateMLDSAKeypair();
  words = generatePhrase();
});

const AT = 1796000000000;
const VP_ID = "tip://vp/US-0e7db4040667073a";
const ORG_TIP_ID = "tip://id/US-0123456789abcdef";
const KEY_FILE_TEXT = JSON.stringify({ version: "tip-key-export-v3", tipId: ORG_TIP_ID, encrypted: "AAAA" }, null, 2);

function _unsigned(body) {
  const { signature, ...rest } = body;
  return rest;
}

function _body(overrides = {}) {
  return handover.buildHandover({
    vpId: VP_ID, orgTipId: ORG_TIP_ID, orgName: "Example Media Inc", keyFileText: KEY_FILE_TEXT, words, ...overrides,
  }, vpKp.privateKey, AT);
}

describe("signed body", () => {
  test("carries exactly the agreed fields and verifies with the VP key", () => {
    const body = _body();
    expect(Object.keys(body).sort()).toEqual(
      ["key_file", "org_name", "org_tip_id", "requested_at", "signature", "vp_id", "words"]);
    expect(body.vp_id).toBe(VP_ID);
    expect(body.requested_at).toBe(AT);
    expect(body.org_tip_id).toBe(ORG_TIP_ID);
    expect(body.org_name).toBe("Example Media Inc");
    expect(body.key_file).toBe(KEY_FILE_TEXT);
    expect(body.words).toBe(words);
    expect(verifyPayload(_unsigned(body), body.signature, vpKp.publicKey)).toBe(true);
  });

  test("requested_at defaults to now in epoch ms", () => {
    const before = nowMs();
    const body = handover.buildHandover({
      vpId: VP_ID, orgTipId: ORG_TIP_ID, orgName: "Example Media Inc", keyFileText: KEY_FILE_TEXT, words,
    }, vpKp.privateKey);
    expect(body.requested_at).toBeGreaterThanOrEqual(before - 1000);
    expect(body.requested_at).toBeLessThanOrEqual(nowMs() + 1000);
  });

  test("the words go out as 12 lowercase words with single spaces", () => {
    const typed = words.toUpperCase().split(" ").map((w, i) => `${i + 1}. ${w}`).join(",\n");
    const body = _body({ words: typed });
    expect(body.words).toBe(words);
    expect(body.words).toMatch(/^[a-z]+( [a-z]+){11}$/);
  });

  test("refuses words that are not a valid phrase, and missing fields", () => {
    expect(() => _body({ words: "abandon abandon" })).toThrow(/not a valid phrase/);
    expect(() => _body({ keyFileText: "" })).toThrow(/key_file/);
    expect(() => _body({ orgTipId: undefined })).toThrow(/org_tip_id/);
  });

  test.each(["key_file", "org_name", "org_tip_id", "vp_id", "words"])("changing %s breaks the signature", (field) => {
    const body = _body();
    expect(verifyPayload({ ..._unsigned(body), [field]: `${body[field]}x` }, body.signature, vpKp.publicKey)).toBe(false);
  });

  test("another key's signature does not verify", () => {
    const body = _body();
    expect(verifyPayload(_unsigned(body), body.signature, generateMLDSAKeypair().publicKey)).toBe(false);
  });
});

describe("delivery", () => {
  let server, url, seen, reply;
  beforeAll(async () => {
    server = http.createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => { raw += c; });
      req.on("end", () => {
        seen.push({ method: req.method, path: req.url, body: JSON.parse(raw) });
        res.writeHead(reply.status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(reply.body));
      });
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${server.address().port}`;
  });
  afterAll(() => new Promise((r) => server.close(r)));
  beforeEach(() => {
    seen = [];
    reply = { status: 201, body: { ok: true, handover: { url: "https://vp.example/h/abc", expires_at: 1796086400 } } };
  });

  test("POSTs the signed body to /api/recovery/handover and returns the link", async () => {
    const out = await handover.send(url, _body());
    expect(out).toEqual({ url: "https://vp.example/h/abc", expires_at: 1796086400 });
    expect(seen.map((s) => [s.method, s.path])).toEqual([["POST", "/api/recovery/handover"]]);
    expect(verifyPayload(_unsigned(seen[0].body), seen[0].body.signature, vpKp.publicKey)).toBe(true);
  });

  test("a VP served under a sub-path keeps its prefix", async () => {
    await handover.send(`${url}/vp/`, _body());
    expect(seen.map((s) => s.path)).toEqual(["/vp/api/recovery/handover"]);
  });

  test("a refusal surfaces with its code and message", async () => {
    reply = { status: 403, body: { error: { code: "vp_not_allowed", message: "this VP may not hand over keys" } } };
    await expect(handover.send(url, _body())).rejects.toMatchObject({
      status: 403, data: reply.body, message: expect.stringMatching(/vp_not_allowed/),
    });
  });

  test("a 2xx reply without a link is an error", async () => {
    reply = { status: 201, body: { ok: true } };
    await expect(handover.send(url, _body())).rejects.toThrow(/no handover link/);
  });

  test("an unreachable VP is an error, not a silent success", async () => {
    await expect(handover.send("http://127.0.0.1:1", _body())).rejects.toThrow();
  });

  test("never sends the words over plain HTTP to another host", async () => {
    await expect(handover.send("http://vp.example.com", _body())).rejects.toThrow(/https/);
    expect(() => handover.assertSafeTransport("https://vp.theailab.org")).not.toThrow();
    expect(() => handover.assertSafeTransport("http://localhost:5050")).not.toThrow();
    expect(seen).toEqual([]);
  });
});
