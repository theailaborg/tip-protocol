/**
 * @file tests/vp-lab-ledger.test.js
 * @description The registration machine's messages to the VP's Lab-issued org
 * ID ledger: exact field sets, a signature the VP can verify with its own
 * public key (the standard body recipe), tampering detected, and the reserve /
 * confirm calls hitting the right paths with errors surfaced, never swallowed.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const http = require("http");

const SHARED = path.resolve(__dirname, "../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { verifyPayload } = require(path.resolve(__dirname, "../src/schemas/_common"));
const ledger = require(path.resolve(__dirname, "../../scripts/vp-lab-ledger"));

let vpKp;
beforeAll(async () => {
  await initCrypto();
  vpKp = generateMLDSAKeypair();
});

const LAB_ID = "TIPORG-US-3MKXNR63CBQX-64";
const AT = 1796000000000;

function _unsigned(body) {
  const { signature, ...rest } = body;
  return rest;
}

function _reservation() {
  return ledger.buildReservation({
    labId: LAB_ID, orgName: "IETE PAC USA", region: "US", foundedOn: "2026-11-03",
    reason: "new chapter, no EIN yet", vpId: "tip://vp/US-0e7db4040667073a", nodeUrl: "https://node.theailab.org",
  }, vpKp.privateKey, AT);
}

function _confirmation() {
  return ledger.buildConfirmation({
    labId: LAB_ID, tipId: "tip://id/US-0123456789abcdef", dedupHash: "123456789", vpId: "tip://vp/US-0e7db4040667073a",
  }, vpKp.privateKey, AT);
}

describe("signed bodies", () => {
  test("a reservation carries exactly the agreed fields and verifies with the VP key", () => {
    const body = _reservation();
    expect(Object.keys(_unsigned(body)).sort()).toEqual(
      ["founded_on", "lab_id", "node_url", "org_name", "reason", "region", "requested_at", "vp_id"]);
    expect(body.requested_at).toBe(AT);
    expect(verifyPayload(_unsigned(body), body.signature, vpKp.publicKey)).toBe(true);
  });

  test("a confirmation carries exactly the agreed fields and verifies with the VP key", () => {
    const body = _confirmation();
    expect(Object.keys(_unsigned(body)).sort()).toEqual(["dedup_hash", "lab_id", "requested_at", "tip_id", "vp_id"]);
    expect(verifyPayload(_unsigned(body), body.signature, vpKp.publicKey)).toBe(true);
  });

  test.each(["org_name", "lab_id", "region", "founded_on"])("changing %s breaks the reservation signature", (field) => {
    const body = _reservation();
    expect(verifyPayload({ ..._unsigned(body), [field]: `${body[field]}x` }, body.signature, vpKp.publicKey)).toBe(false);
  });

  test("a void carries exactly the agreed fields and verifies with the VP key", () => {
    const body = ledger.buildVoid({ labId: LAB_ID, foundedOn: "2026-11-03", reason: "registration failed", vpId: "tip://vp/US-0e7db4040667073a" }, vpKp.privateKey, AT);
    expect(Object.keys(_unsigned(body)).sort()).toEqual(["founded_on", "lab_id", "reason", "requested_at", "vp_id"]);
    expect(verifyPayload(_unsigned(body), body.signature, vpKp.publicKey)).toBe(true);
    expect(verifyPayload({ ..._unsigned(body), reason: "other" }, body.signature, vpKp.publicKey)).toBe(false);
  });

  test("another key's signature does not verify", () => {
    const body = _confirmation();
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
  beforeEach(() => { seen = []; reply = { status: 200, body: { ok: true } }; });

  test("reserve, confirm and void POST the signed bodies to their paths", async () => {
    await ledger.reserve(url, _reservation());
    await ledger.confirm(url, _confirmation());
    await ledger.voidReservation(url, ledger.buildVoid({ labId: LAB_ID, foundedOn: "2026-11-03", reason: "registration failed", vpId: "tip://vp/x" }, vpKp.privateKey, AT));
    expect(seen.map((s) => [s.method, s.path])).toEqual([
      ["POST", "/api/lab-org-ids"],
      ["POST", `/api/lab-org-ids/${encodeURIComponent(LAB_ID)}/registered`],
      ["POST", `/api/lab-org-ids/${encodeURIComponent(LAB_ID)}/void`],
    ]);
    // ML-DSA signing is hedged (randomised): compare the fields, verify what arrived.
    expect(_unsigned(seen[0].body)).toEqual(_unsigned(_reservation()));
    expect(verifyPayload(_unsigned(seen[0].body), seen[0].body.signature, vpKp.publicKey)).toBe(true);
  });

  test("a VP served under a sub-path keeps its prefix", async () => {
    await ledger.reserve(`${url}/vp/`, _reservation());
    expect(seen.map((s) => s.path)).toEqual(["/vp/api/lab-org-ids"]);
  });

  test("identityOnChain reads the node's identity record; waitForIdentity gives up after its window", async () => {
    const hits = [];
    const node = http.createServer((req, res) => {
      hits.push(req.url);
      const known = req.url === `/v1/identity/${encodeURIComponent("tip://id/US-0123456789abcdef")}`;
      res.writeHead(known ? 200 : 404, { "Content-Type": "application/json" });
      res.end(JSON.stringify(known ? { data: { tip_id: "tip://id/US-0123456789abcdef" } } : { error: "not found" }));
    });
    await new Promise((r) => node.listen(0, "127.0.0.1", r));
    const nodeUrl = `http://127.0.0.1:${node.address().port}/`;
    try {
      expect(await ledger.identityOnChain(nodeUrl, "tip://id/US-0123456789abcdef")).toBe(true);
      expect(await ledger.waitForIdentity(nodeUrl, "tip://id/US-ffffffffffffffff", 300, 100)).toBe(false);
      expect(hits.length).toBeGreaterThanOrEqual(3);
    } finally {
      await new Promise((r) => node.close(r));
    }
  });

  test("a refusal surfaces with its status and body", async () => {
    reply = { status: 409, body: { error: "a Lab ID is already issued for this organization" } };
    await expect(ledger.reserve(url, _reservation())).rejects.toMatchObject({ status: 409, data: reply.body });
  });

  test("an unreachable VP is an error, not a silent success", async () => {
    await expect(ledger.reserve("http://127.0.0.1:1", _reservation())).rejects.toThrow();
  });
});
