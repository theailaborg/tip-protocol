/**
 * @file @tip-protocol/node/src/network/p2p-key-store.js
 * @description The node's libp2p network key.
 *
 * Two modes (TIP_P2P_KEY_MODE):
 *   derived  the key computed from the node id (peer-key.js). Every node used
 *            this until 2.9.21; kept as the default so peer lists keep working
 *            until each node is moved.
 *   secret   a random Ed25519 key created once and kept in the node's data
 *            directory. The handshake (v2) proves the node controls it, and a
 *            signed binding tells the rest of the network its peer id.
 *
 * The secret key file is written atomically with mode 0600 and never logged.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");
const { deriveP2pPrivateKey } = require("./peer-key");

const KEY_FILE_NAME = "p2p-ed25519.key";

let _keys = null;
async function _loadKeys() {
  if (_keys) return _keys;
  const k = await import("@libp2p/crypto/keys");
  _keys = { generateKeyPair: k.generateKeyPair, privateKeyToProtobuf: k.privateKeyToProtobuf, privateKeyFromProtobuf: k.privateKeyFromProtobuf };
  return _keys;
}

function _writeAtomic(file, buf) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.tmp`);
  // Written, flushed to disk, then renamed, so a power loss leaves either the
  // old file or the new one, never an empty one.
  const fd = fs.openSync(tmp, "w", 0o600);
  try { fs.writeSync(fd, buf); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
  try { const dfd = fs.openSync(dir, "r"); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } } catch { /* not supported everywhere */ }
  try { fs.chmodSync(file, 0o600); } catch { /* best effort on odd filesystems */ }
}

/**
 * Resolve the mode and key file from options or the environment.
 * @returns {{ mode: "derived"|"secret", file: string|null }}
 */
function resolveKeyConfig({ mode, keyFile, dataDir } = {}) {
  const m = String(mode || process.env.TIP_P2P_KEY_MODE || "derived").toLowerCase();
  if (m !== "derived" && m !== "secret") throw new Error(`TIP_P2P_KEY_MODE must be "derived" or "secret", got "${m}"`);
  const file = keyFile || process.env.TIP_P2P_KEY_FILE || (dataDir ? path.join(dataDir, KEY_FILE_NAME) : null);
  return { mode: m, file };
}

/**
 * Load (or, in secret mode, create once) the node's libp2p private key.
 * @returns {Promise<{ privateKey, mode: string, created: boolean }>}
 */
/** What an operator reads when the key file cannot be used. */
function damagedKeyMessage(file, err) {
  const detail = err && err.message ? ` (${err.message})` : "";
  return `The network key file ${file} is damaged and cannot be read${detail}. `
    + "The node did not start. To fix it, delete that file and start the node again: "
    + "the node creates a new network key and announces it to its peers. "
    + "The node's TIP identity (its .tip.json file) is not affected.";
}

async function loadP2pKey({ nodeId, mode, keyFile, dataDir } = {}) {
  const cfg = resolveKeyConfig({ mode, keyFile, dataDir });
  if (cfg.mode === "derived") {
    return { privateKey: await deriveP2pPrivateKey(nodeId), mode: "derived", created: false };
  }
  if (!cfg.file) throw new Error("TIP_P2P_KEY_MODE=secret needs a data directory or TIP_P2P_KEY_FILE");
  const { generateKeyPair, privateKeyToProtobuf, privateKeyFromProtobuf } = await _loadKeys();
  if (fs.existsSync(cfg.file)) {
    const st = fs.statSync(cfg.file);
    if ((st.mode & 0o077) !== 0) { try { fs.chmodSync(cfg.file, 0o600); } catch { /* reported below if unreadable */ } }
    let privateKey;
    try {
      privateKey = privateKeyFromProtobuf(fs.readFileSync(cfg.file));
      if (privateKey.type !== "Ed25519") throw new Error(`it holds a ${privateKey.type} key, expected Ed25519`);
    } catch (err) {
      // Never guess or replace the key silently: stop, and say how to fix it.
      throw new Error(damagedKeyMessage(cfg.file, err));
    }
    return { privateKey, mode: "secret", created: false };
  }
  const privateKey = await generateKeyPair("Ed25519");
  _writeAtomic(cfg.file, Buffer.from(privateKeyToProtobuf(privateKey)));
  return { privateKey, mode: "secret", created: true };
}

module.exports = { loadP2pKey, resolveKeyConfig, KEY_FILE_NAME, _writeAtomic };
