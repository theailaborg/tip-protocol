/**
 * @file tests/scripts/org-key-handover.test.js
 * @description org-key-handover.js hands a kept organization key file (and,
 * for an organization that runs a node, the node's files, never a genesis) to
 * the VP only after the words open the key file, the chain shows the
 * organization active with the same key and its node registered under it, and
 * deletes the key file only once the VP has taken it.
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
const { KEY_FILE_EXPORT, MAINNET_GENESIS_HASH } = require(path.join(SHARED, "constants"));
const { writePartnerReadme, NETWORK_LINE_MAINNET, NETWORK_LINE_TEST } = require(path.join(SCRIPTS, "partner-readme"));

const TIP_ID = "tip://id/IN-0123456789abcdef";
const VP_ID = "tip://vp/US-fedcba9876543210";
const NODE_ID = "tip://node/0123456789abcdef";
const NODE_KEY_NAME = "tip-node-0123456789abcdef.tip.json";
const KEYPAIR = { publicKey: "cd".repeat(1952), privateKey: "ab".repeat(4032) };
const NODE_URL = "https://node.example";
const VP_URL = "https://vp.example";
const TEST_GENESIS_HASH = "1b8e44f3436d6fbc0433785de8c18444b196cd300547d6e97b31dbbd7efa47b1";

let vp;
let dir;
let keyFile;
let nodeDir;
let phrase;

beforeAll(async () => {
  await initCrypto();
  const kp = generateMLDSAKeypair();
  vp = { vp_id: VP_ID, public_key: kp.publicKey, private_key: kp.privateKey };
});

// The two lines register-node.js --production writes for this key.
const ENV_HEAD = `TIP_NODE_ID=${NODE_ID}\nTIP_NODE_CREDENTIALS_FILE=genesis-data/backups/${NODE_KEY_NAME}\n`;

function writeEnv(text) {
  fs.writeFileSync(path.join(nodeDir, "acme-node.env"), ENV_HEAD + text, { mode: 0o600 });
}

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
  fs.mkdirSync(path.join(dir, "org"));
  nodeDir = path.join(dir, "node");
  fs.mkdirSync(nodeDir);
  keyFile = path.join(dir, "org", "id-IN-0123456789abcdef.tip.json");
  fs.writeFileSync(keyFile, keyFileText, { mode: 0o600 });
  fs.writeFileSync(path.join(nodeDir, NODE_KEY_NAME), JSON.stringify({ node_id: NODE_ID, private_key: "ab", public_key: "cd" }));
  writeEnv("TIP_CLASSIFIER_KEY=ck_1234abcd.secret\nTIP_METRICS_TOKEN=prod-token\n");
  fs.writeFileSync(path.join(dir, "README.md"), "# Your TIP credentials\n");
});

afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

const onChain = (overrides = {}) => async () => ({
  tip_id: TIP_ID, status: "active", public_key: KEYPAIR.publicKey, tip_id_type: "organization", ...overrides,
});
const nodeOnChain = (overrides = {}, genesisHash = MAINNET_GENESIS_HASH) => async () => ({
  node: { node_id: NODE_ID, operated_by: TIP_ID, status: "active", ...overrides }, genesisHash,
});
const vpReply = { url: "https://vp.example/handover#t=abc", expires_at: 1767000000 };
const base = (over = {}) => ({ keyFile, phrase, vpUrl: VP_URL, vp, nodeUrl: NODE_URL, orgOnly: true, ...over });
const withNode = (over = {}) => base({ orgOnly: false, nodeDir, ...over });

describe("org-key-handover, organization only", () => {
  test("sends the exact file and the words, signed by the VP, then deletes the file", async () => {
    const sent = [];
    const r = await handOverKeyFile(base(), {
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
    expect(r).toMatchObject({ tipId: TIP_ID, url: vpReply.url, expires_at: vpReply.expires_at, deleted: true, nodeFiles: [] });
    expect(fs.existsSync(keyFile)).toBe(false);
  });

  test("keeps the file and sends nothing when the words do not open it", async () => {
    const send = jest.fn();
    await expect(handOverKeyFile(base({ phrase: generatePhrase() }), { lookup: onChain(), send })).rejects.toThrow(/do not open/);
    expect(send).not.toHaveBeenCalled();
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test.each([
    ["not on chain", async () => null, /not on chain/],
    ["not active", onChain({ status: "revoked" }), /revoked on chain, not active/],
    ["another key on chain", onChain({ public_key: "ef".repeat(1952) }), /does not hold the key/],
  ])("keeps the file when the organization is %s", async (_, lookup, err) => {
    const send = jest.fn();
    await expect(handOverKeyFile(base(), { lookup, send })).rejects.toThrow(err);
    expect(send).not.toHaveBeenCalled();
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test("keeps the file when the VP refuses or cannot be reached", async () => {
    await expect(handOverKeyFile(base(), {
      lookup: onChain(), send: async () => { throw new Error("VP refused: 401"); },
    })).rejects.toThrow(/401/);
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test("refuses a file registered through another VP, and a plain-http VP", async () => {
    const send = jest.fn();
    const other = { ...vp, vp_id: "tip://vp/US-0000000000000000" };
    await expect(handOverKeyFile(base({ vp: other }), { lookup: onChain(), send })).rejects.toThrow(/registered through/);
    await expect(handOverKeyFile(base({ vpUrl: "http://vp.example" }), { lookup: onChain(), send })).rejects.toThrow(/https/);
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
    await expect(handOverKeyFile(base({ phrase: datePassword(date) }), { lookup: onChain(), send }))
      .rejects.toThrow(/12 recovery words/);
    expect(send).not.toHaveBeenCalled();
  });

  test("needs exactly one of a node folder or --org-only", async () => {
    const send = jest.fn();
    await expect(handOverKeyFile(base({ orgOnly: false }), { lookup: onChain(), send })).rejects.toThrow(/--node-dir/);
    await expect(handOverKeyFile(base({ nodeDir }), { lookup: onChain(), send })).rejects.toThrow(/--node-dir/);
    expect(send).not.toHaveBeenCalled();
  });
});

describe("org-key-handover, with the node's files on the same link", () => {
  test("sends the node key, node.env and the README under their delivery names, signed", async () => {
    const sent = [];
    const r = await handOverKeyFile(withNode(), {
      lookup: onChain(), lookupNode: nodeOnChain(),
      send: async (url, body) => { sent.push(body); return vpReply; },
    });
    const { signature, ...body } = sent[0];
    expect(body.node_files.map((f) => f.name)).toEqual([`NODE-KEY__${NODE_KEY_NAME}`, "README.md", "node.env"]);
    expect(body.node_files.find((f) => f.name === "node.env").content).toContain("TIP_CLASSIFIER_KEY=ck_1234abcd.secret");
    expect(JSON.parse(body.node_files[0].content).node_id).toBe(NODE_ID);
    expect(verifyPayload(body, signature, vp.public_key)).toBe(true);
    expect(r).toMatchObject({ nodeId: NODE_ID, nodeFiles: [`NODE-KEY__${NODE_KEY_NAME}`, "README.md", "node.env"], testNetwork: false });
    expect(fs.existsSync(keyFile)).toBe(false);
    expect(fs.existsSync(path.join(nodeDir, NODE_KEY_NAME))).toBe(true);
  });

  test.each([
    ["is not registered yet", async () => ({ node: null, genesisHash: MAINNET_GENESIS_HASH }), /not registered/],
    ["is on a chain that does not report its genesis", nodeOnChain({}, null), /network is unknown/],
    ["is operated by another organization", nodeOnChain({ operated_by: "tip://id/US-ffffffffffffffff" }), /operated by/],
  ])("keeps everything when the node %s", async (_, lookupNode, err) => {
    const send = jest.fn();
    await expect(handOverKeyFile(withNode(), { lookup: onChain(), lookupNode, send })).rejects.toThrow(err);
    expect(send).not.toHaveBeenCalled();
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test("refuses a node.env without its classifier key or metrics token", async () => {
    const send = jest.fn();
    writeEnv("TIP_CLASSIFIER_KEY=\nTIP_METRICS_TOKEN=prod-token\n");
    await expect(handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain(), send }))
      .rejects.toThrow(/TIP_CLASSIFIER_KEY/);
    writeEnv("TIP_CLASSIFIER_KEY=ck_1234abcd.secret\n");
    await expect(handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain(), send }))
      .rejects.toThrow(/TIP_METRICS_TOKEN/);
    writeEnv("TIP_CLASSIFIER_KEY=ck_1234abcd.secret\nTIP_METRICS_TOKEN=prod-token\nTIP_CLASSIFIER_KEY=\n");
    await expect(handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain(), send }))
      .rejects.toThrow(/TIP_CLASSIFIER_KEY/);
    expect(send).not.toHaveBeenCalled();
  });

  test("refuses a node.env for another node, or one written without --production", async () => {
    const send = jest.fn();
    writeEnv("TIP_CLASSIFIER_KEY=ck_1234abcd.secret\nTIP_METRICS_TOKEN=prod-token\nTIP_NODE_ID=tip://node/ffffffffffffffff\n");
    await expect(handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain(), send }))
      .rejects.toThrow(/not this node key's/);
    writeEnv("TIP_CLASSIFIER_KEY=ck_1234abcd.secret\nTIP_METRICS_TOKEN=prod-token\n" +
      `TIP_NODE_CREDENTIALS_FILE=generated/acme/node/${NODE_KEY_NAME}\n`);
    await expect(handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain(), send }))
      .rejects.toThrow(/register the node with --production/);
    expect(send).not.toHaveBeenCalled();
    expect(fs.existsSync(keyFile)).toBe(true);
  });

  test("tells the test network by the chain's genesis: its token is allowed and its README says so", async () => {
    const send = jest.fn(async () => vpReply);
    writeEnv("TIP_CLASSIFIER_KEY=ck_1234abcd.secret\nTIP_METRICS_TOKEN=certtest-abc\n");
    writePartnerReadme(dir);
    await expect(handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain(), send }))
      .rejects.toThrow(/test-network metrics token, and the node is on mainnet/);
    const r = await handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain({}, TEST_GENESIS_HASH), send });
    expect(r.testNetwork).toBe(true);
    const readme = send.mock.calls[0][1].node_files.find((f) => f.name === "README.md").content;
    expect(readme.split("\n")).toContain(NETWORK_LINE_TEST);
    expect(readme.split("\n")).not.toContain(NETWORK_LINE_MAINNET);
  });

  test("never sends a genesis, even one left in the partner folder", async () => {
    const send = jest.fn(async () => vpReply);
    fs.writeFileSync(path.join(dir, "genesis.json"), "{\"genesis_hash\":\"1b8e44f3\"}");
    const r = await handOverKeyFile(withNode(), { lookup: onChain(), lookupNode: nodeOnChain({}, TEST_GENESIS_HASH), send });
    expect(r.nodeFiles).not.toContain("genesis.json");
    expect(send.mock.calls[0][1].node_files.map((f) => f.name)).not.toContain("genesis.json");
  });

  test("knows mainnet by the genesis this repository ships", () => {
    const genesis = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../../genesis-data/genesis.json"), "utf8"));
    expect(genesis.genesis_hash).toBe(MAINNET_GENESIS_HASH);
  });
});
