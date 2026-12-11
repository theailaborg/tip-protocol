/**
 * @file tests/network/p2p-secret-keys.test.js
 * @description Secret network keys and node-id -> peer-id bindings.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { loadP2pKey, resolveKeyConfig, KEY_FILE_NAME } = require(path.join(SRC, "network", "p2p-key-store"));
const { signBinding, verifyBinding, createBindingStore } = require(path.join(SRC, "network", "p2p-bindings"));
const { deriveP2pPeerId } = require(path.join(SRC, "network", "peer-key"));

const CHAIN = "tip-test-chain";
const GENESIS = "a".repeat(64);
let tmp;
let A; let B;

async function peerIdOf(privateKey) {
  const { peerIdFromPrivateKey } = await import("@libp2p/peer-id");
  return peerIdFromPrivateKey(privateKey).toString();
}

beforeAll(async () => {
  await initCrypto();
  A = { id: "tip://node/sk-a", ...generateMLDSAKeypair() };
  B = { id: "tip://node/sk-b", ...generateMLDSAKeypair() };
});
beforeEach(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tip-p2pkey-")); });
afterEach(() => { fs.rmSync(tmp, { recursive: true, force: true }); });

describe("network key store", () => {
  test("derived mode gives the same peer id as before (compatibility)", async () => {
    const { privateKey, mode } = await loadP2pKey({ nodeId: A.id, mode: "derived" });
    expect(mode).toBe("derived");
    expect(await peerIdOf(privateKey)).toBe(await deriveP2pPeerId(A.id));
  });

  test("secret mode creates a private file once and reloads the same key", async () => {
    const first = await loadP2pKey({ nodeId: A.id, mode: "secret", dataDir: tmp });
    expect(first.created).toBe(true);
    const file = path.join(tmp, KEY_FILE_NAME);
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    const again = await loadP2pKey({ nodeId: A.id, mode: "secret", dataDir: tmp });
    expect(again.created).toBe(false);
    expect(await peerIdOf(again.privateKey)).toBe(await peerIdOf(first.privateKey));
    expect(await peerIdOf(first.privateKey)).not.toBe(await deriveP2pPeerId(A.id));   // not computable from the node id
  });

  test("two nodes in secret mode get unrelated keys", async () => {
    const a = await loadP2pKey({ nodeId: A.id, mode: "secret", keyFile: path.join(tmp, "a.key") });
    const b = await loadP2pKey({ nodeId: A.id, mode: "secret", keyFile: path.join(tmp, "b.key") });
    expect(await peerIdOf(a.privateKey)).not.toBe(await peerIdOf(b.privateKey));
  });

  test("a bad mode or a secret mode without a place to keep the key is refused", async () => {
    expect(() => resolveKeyConfig({ mode: "plaintext" })).toThrow(/derived.*secret/);
    await expect(loadP2pKey({ nodeId: A.id, mode: "secret" })).rejects.toThrow(/data directory/);
  });

  test("a damaged or empty key file stops the node with a message that says how to fix it", async () => {
    for (const [name, bytes] of [["damaged.key", Buffer.from("garbage")], ["empty.key", Buffer.alloc(0)]]) {
      const file = path.join(tmp, name);
      fs.writeFileSync(file, bytes, { mode: 0o600 });
      const err = await loadP2pKey({ nodeId: A.id, mode: "secret", keyFile: file }).catch((e) => e);
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toContain(`The network key file ${file} is damaged and cannot be read`);
      expect(err.message).toContain("The node did not start. To fix it, delete that file and start the node again");
      expect(err.message).toContain("TIP identity (its .tip.json file) is not affected");
      expect(fs.readFileSync(file).equals(bytes)).toBe(true);   // never replaced silently
    }
  });

  test("after the damaged file is deleted, the node creates a new key", async () => {
    const file = path.join(tmp, "k.key");
    fs.writeFileSync(file, "garbage");
    await expect(loadP2pKey({ nodeId: A.id, mode: "secret", keyFile: file })).rejects.toThrow(/damaged/);
    fs.unlinkSync(file);
    const r = await loadP2pKey({ nodeId: A.id, mode: "secret", keyFile: file });
    expect(r.created).toBe(true);
  });

  test("an over-permissive key file is tightened to 0600 on load", async () => {
    await loadP2pKey({ nodeId: A.id, mode: "secret", dataDir: tmp });
    const file = path.join(tmp, KEY_FILE_NAME);
    fs.chmodSync(file, 0o644);
    await loadP2pKey({ nodeId: A.id, mode: "secret", dataDir: tmp });
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
  });
});

describe("node-id -> peer-id bindings", () => {
  const getNodeKey = (id) => ({ [A.id]: A.publicKey, [B.id]: B.publicKey }[id] || null);
  const opts = { chainId: CHAIN, genesisHash: GENESIS, getNodeKey };

  test("a binding signed by the node verifies; tampering does not", () => {
    const b = signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWSecretA", privateKey: A.privateKey });
    expect(verifyBinding(b, opts).ok).toBe(true);
    expect(verifyBinding({ ...b, peerId: "12D3KooWAttacker" }, opts).ok).toBe(false);
    expect(verifyBinding({ ...b, issuedAt: b.issuedAt + 1 }, opts).ok).toBe(false);
  });

  test("a binding for node A signed with node B's key is refused", () => {
    const b = signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWX", privateKey: B.privateKey });
    expect(verifyBinding(b, opts).error).toBe("bad signature");
  });

  test("a binding dated in the future, or announced by another peer, is refused", () => {
    const future = signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWX", privateKey: A.privateKey, issuedAt: nowMs() + 60 * 60 * 1000 });
    expect(verifyBinding(future, opts).error).toBe("issued in the future");
    const b = signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWX", privateKey: A.privateKey });
    expect(verifyBinding(b, { ...opts, author: "12D3KooWSomeoneElse" }).error).toBe("author is not the bound peer");
  });

  test("newest binding wins; an older one is ignored", () => {
    const store = createBindingStore({ ...opts, minUpdateMs: 0 });
    const older = signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWOld", privateKey: A.privateKey, issuedAt: 1000 });
    const newer = signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWNew", privateKey: A.privateKey, issuedAt: 2000 });
    expect(store.add(newer).updated).toBe(true);
    expect(store.add(older).stale).toBe(true);
    expect(store.get(A.id).peerId).toBe("12D3KooWNew");
  });

  test("saved bindings are re-verified on load; a tampered entry is dropped", () => {
    const file = path.join(tmp, "b.json");
    const store = createBindingStore({ ...opts, file });
    store.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWA", privateKey: A.privateKey }));
    store.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: B.id, peerId: "12D3KooWB", privateKey: B.privateKey }));
    store.flush();
    const saved = JSON.parse(fs.readFileSync(file, "utf8"));
    saved.find((x) => x.nodeId === B.id).peerId = "12D3KooWAttacker";
    fs.writeFileSync(file, JSON.stringify(saved));
    const reloaded = createBindingStore({ ...opts, file });
    expect(reloaded.load()).toBe(1);
    expect(reloaded.get(B.id)).toBe(null);
    expect(reloaded.get(A.id).peerId).toBe("12D3KooWA");
  });

  test("a node's derived peer id stops speaking for it once it moves to a secret key", async () => {
    const store = createBindingStore({ ...opts, derivedPeerId: deriveP2pPeerId });
    const derivedA = await deriveP2pPeerId(A.id);
    expect([...await store.peerIdsFor(A.id)]).toEqual([derivedA]);
    expect(await store.isMigrated(A.id)).toBe(false);
    store.recordProven(A.id, derivedA, 1000);                 // still on the derived key
    expect(await store.isMigrated(A.id)).toBe(false);
    store.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWSecretA", privateKey: A.privateKey, issuedAt: 2000 }), { now: 3000 });
    expect([...await store.peerIdsFor(A.id)]).toEqual(["12D3KooWSecretA"]);
    expect(await store.isMigrated(A.id)).toBe(true);
  });

  test("a node that moves back to its derived key is heard again (newer proof or newer binding wins)", async () => {
    const derivedA = await deriveP2pPeerId(A.id);
    const s1 = createBindingStore({ ...opts, derivedPeerId: deriveP2pPeerId });
    s1.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWSecretA", privateKey: A.privateKey, issuedAt: 1000 }), { now: 1000 });
    expect(await s1.isMigrated(A.id)).toBe(true);
    s1.recordProven(A.id, derivedA, 5000);                    // a fresh v2 proof on the derived id
    expect([...await s1.peerIdsFor(A.id)]).toEqual([derivedA]);
    expect(await s1.isMigrated(A.id)).toBe(false);

    const s2 = createBindingStore({ ...opts, derivedPeerId: deriveP2pPeerId, minUpdateMs: 0 });
    s2.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWSecretA", privateKey: A.privateKey, issuedAt: 1000 }), { now: 1000 });
    s2.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: derivedA, privateKey: A.privateKey, issuedAt: 2000 }), { now: 2000 });
    expect([...await s2.peerIdsFor(A.id)]).toEqual([derivedA]);
    expect(await s2.isMigrated(A.id)).toBe(false);
  });

  test("a restart or move is never held back, but a node flipping its binding over and over is", () => {
    const store = createBindingStore({ ...opts, minUpdateMs: 30000 });
    const at = (i, now) => store.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooW" + i, privateKey: A.privateKey, issuedAt: 1000 + i }), { now });
    expect(at(0, 1000).updated).toBe(true);                 // first binding is free
    for (let i = 1; i <= 4; i++) expect(at(i, 1000 + i).updated).toBe(true);   // burst of four
    expect(at(5, 1006).limited).toBe(true);
    expect(store.get(A.id).peerId).toBe("12D3KooW4");
    expect(at(6, 1006 + 30000).updated).toBe(true);         // one more after the interval
  });

  test("bindings saved before the registry knew a node are kept and taken once it does", () => {
    const file = path.join(tmp, "b.json");
    const s1 = createBindingStore({ ...opts, file });
    s1.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: B.id, peerId: "12D3KooWB", privateKey: B.privateKey }));
    s1.flush();
    let registryReady = false;
    const lateKey = (id) => (id === B.id && registryReady ? B.publicKey : getNodeKey(id === B.id ? "nobody" : id));
    const s2 = createBindingStore({ ...opts, getNodeKey: lateKey, file });
    expect(s2.load()).toBe(0);
    expect(s2.pendingCount()).toBe(1);
    registryReady = true;
    expect(s2.retryPending()).toBe(1);
    expect(s2.get(B.id).peerId).toBe("12D3KooWB");
    expect(s2.pendingCount()).toBe(0);
  });

  test("a binding for a node the registry does not know is reported as unknown, not as bad", () => {
    const store = createBindingStore({ ...opts, getNodeKey: () => null });
    const r = store.add(signBinding({ chainId: CHAIN, genesisHash: GENESIS, nodeId: A.id, peerId: "12D3KooWX", privateKey: A.privateKey }));
    expect(r.ok).toBe(false);
    expect(r.unknown).toBe(true);
  });
});
