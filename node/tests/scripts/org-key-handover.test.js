/**
 * @file tests/scripts/org-key-handover.test.js
 * @description org-key-handover.js hands a kept organization key file to the VP
 * only after the words open it and the chain shows that organization active
 * with the same key, and deletes the file only once the VP has taken it.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");

const SCRIPTS = path.resolve(__dirname, "../../../scripts");
const SHARED = path.resolve(__dirname, "../../../shared");
const { handOverKeyFile } = require(path.join(SCRIPTS, "org-key-handover"));
const { buildOrgKeyFile } = require(path.join(SCRIPTS, "org-key-file"));
const { generatePhrase, encryptPrivateKey, datePassword } = require(path.join(SHARED, "key-file"));
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { verifyPayload } = require(path.resolve(__dirname, "../../src/schemas/_common"));
const { KEY_FILE_EXPORT } = require(path.join(SHARED, "constants"));

const TIP_ID = "tip://id/IN-0123456789abcdef";
const VP_ID = "tip://vp/US-fedcba9876543210";
const KEYPAIR = { publicKey: "cd".repeat(1952), privateKey: "ab".repeat(4032) };
const NODE_URL = "https://node.example";
const VP_URL = "https://vp.example";

let vp;
let dir;
let keyFile;
let phrase;

beforeAll(async () => {
  await initCrypto();
  const kp = generateMLDSAKeypair();
  vp = { vp_id: VP_ID, public_key: kp.publicKey, private_key: kp.privateKey };
});

beforeEach(() => {
  phrase = generatePhrase();
  const { keyFileText } = buildOrgKeyFile({
    tipId: TIP_ID, keypair: KEYPAIR, phrase, incorporated: "2020-07-21", vpId: VP_ID,
    orgName: "Example Traders", region: "IN",
    scheme: { normalized: "ABCFD1234E", name: "PAN (partnership firm)" }, regNumber: "ABCFD1234E",
    dedupHash: "e".repeat(64), registeredAt: 1759633200000, registeredOn: NODE_URL,
    exportedAt: "2026-12-20T03:00:00.000Z",
  });
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-org-handover-"));
  keyFile = path.join(dir, "id-IN-0123456789abcdef.tip.json");
  fs.writeFileSync(keyFile, keyFileText, { mode: 0o600 });
});

afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

const onChain = (overrides = {}) => async () => ({
  tip_id: TIP_ID, status: "active", public_key: KEYPAIR.publicKey, tip_id_type: "organization", ...overrides,
});
const vpReply = { url: "https://vp.example/handover#t=abc", expires_at: 1767000000 };

describe("org-key-handover", () => {
  test("sends the exact file and the words, signed by the VP, then deletes the file", async () => {
    const sent = [];
    const r = await handOverKeyFile({ keyFile, phrase, vpUrl: VP_URL, vp, nodeUrl: NODE_URL }, {
      lookup: onChain(), send: async (url, body) => { sent.push({ url, body }); return vpReply; },
    });
    expect(sent).toHaveLength(1);
    const { signature, ...body } = sent[0].body;
    expect(sent[0].url).toBe(VP_URL);
    expect(Object.keys(body).sort()).toEqual(["key_file", "org_name", "org_tip_id", "requested_at", "vp_id", "words"]);
    expect(body.org_tip_id).toBe(TIP_ID);
    expect(body.org_name).toBe("Example Traders");
    expect(body.words).toBe(phrase);
    expect(verifyPayload(body, signature, vp.public_key)).toBe(true);
    expect(r).toMatchObject({ tipId: TIP_ID, url: vpReply.url, expires_at: vpReply.expires_at, deleted: true });
    expect(fs.existsSync(keyFile)).toBe(false);
  });

  test("keeps the file and sends nothing when the words do not open it", async () => {
    const send = jest.fn();
    const other = generatePhrase();
    await expect(handOverKeyFile({ keyFile, phrase: other, vpUrl: VP_URL, vp, nodeUrl: NODE_URL },
      { lookup: onChain(), send })).rejects.toThrow(/do not open/);
    expect(send).not.toHaveBeenCalled();
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test.each([
    ["not on chain", async () => null, /not on chain/],
    ["not active", onChain({ status: "revoked" }), /revoked on chain, not active/],
    ["another key on chain", onChain({ public_key: "ef".repeat(1952) }), /does not hold the key/],
  ])("keeps the file when the organization is %s", async (_, lookup, err) => {
    const send = jest.fn();
    await expect(handOverKeyFile({ keyFile, phrase, vpUrl: VP_URL, vp, nodeUrl: NODE_URL }, { lookup, send }))
      .rejects.toThrow(err);
    expect(send).not.toHaveBeenCalled();
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test("keeps the file when the VP refuses or cannot be reached", async () => {
    await expect(handOverKeyFile({ keyFile, phrase, vpUrl: VP_URL, vp, nodeUrl: NODE_URL }, {
      lookup: onChain(), send: async () => { throw new Error("VP refused: 401"); },
    })).rejects.toThrow(/401/);
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test("refuses a file registered through another VP, and a plain-http VP", async () => {
    const send = jest.fn();
    const other = { ...vp, vp_id: "tip://vp/US-0000000000000000" };
    await expect(handOverKeyFile({ keyFile, phrase, vpUrl: VP_URL, vp: other, nodeUrl: NODE_URL },
      { lookup: onChain(), send })).rejects.toThrow(/registered through/);
    await expect(handOverKeyFile({ keyFile, phrase, vpUrl: "http://vp.example", vp, nodeUrl: NODE_URL },
      { lookup: onChain(), send })).rejects.toThrow(/https/);
    expect(send).not.toHaveBeenCalled();
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test("refuses an older date-locked key file", async () => {
    const date = "2020-07-21";
    fs.writeFileSync(keyFile, JSON.stringify({
      version: KEY_FILE_EXPORT.VERSION, tipId: TIP_ID, publicKey: KEYPAIR.publicKey,
      encrypted: encryptPrivateKey(KEYPAIR.privateKey, datePassword(date)), tip_id_type: "organization", vp_id: VP_ID,
    }));
    const send = jest.fn();
    await expect(handOverKeyFile({ keyFile, phrase: datePassword(date), vpUrl: VP_URL, vp, nodeUrl: NODE_URL },
      { lookup: onChain(), send })).rejects.toThrow(/12 recovery words/);
    expect(send).not.toHaveBeenCalled();
  });
});
