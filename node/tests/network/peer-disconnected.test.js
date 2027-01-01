/**
 * @file tests/network/peer-disconnected.test.js
 * @description Two real nodes on loopback: when the connection closes, the
 * registered callback gets the peer id. The snapshot source uses it to stop
 * keeping certificates for a joiner that has gone.
 *
 * Runs in a plain Node process: Jest cannot link the libp2p modules.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const { execFileSync } = require("child_process");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");

const script = `
(async () => {
  await require(${JSON.stringify(path.join(SHARED, "crypto"))}).initCrypto();
  require(${JSON.stringify(path.join(SHARED, "protocol-constants"))}).init(
    require(${JSON.stringify(path.join(SRC, "genesis"))}).getGenesisPayload().protocol_constants);
  const { createNetworkNode } = require(${JSON.stringify(path.join(SRC, "network", "node"))});
  const options = { port: 0, listenHost: "127.0.0.1", enableMdns: false };
  const source = await createNetworkNode(options);
  const joiner = await createNetworkNode(options);
  await source.node.start();
  await joiner.node.start();
  const gone = new Promise((resolve) => source.onPeerDisconnected(resolve));
  await joiner.node.dial(source.node.getMultiaddrs()[0]);
  await joiner.node.hangUp(source.node.peerId);
  console.log("RESULT " + ((await gone) === joiner.peerId));
  process.exit(0);
})().catch((err) => { console.log("RESULT " + err.stack); process.exit(1); });
`;

test("onPeerDisconnected reports the peer whose connection closed", () => {
  const out = execFileSync(process.execPath, ["-e", script], {
    encoding: "utf8", timeout: 25000, env: { ...process.env, NODE_OPTIONS: "", TIP_P2P_KEY_MODE: "" },
  });
  expect(out).toMatch(/RESULT true/);
}, 30000);
