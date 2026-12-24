/**
 * @file tests/helpers/fast-crypto.js
 * @description Stand-in for the ML-DSA calls of shared/crypto in long
 * consensus simulations, so hundreds of seeded runs finish in minutes. A
 * signature is a hash of the signer's public key and the message: it binds
 * the signer and the message as a real one does, it is just not secret.
 * Everything else (hashing, tx ids, the codecs) is the real module.
 *
 *   jest.mock(SHARED_CRYPTO_PATH, () => require(FAST_CRYPTO)(jest.requireActual(SHARED_CRYPTO_PATH)));
 *
 * Never used outside tests.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const nodeCrypto = require("crypto");

const _h = (s) => nodeCrypto.createHash("sha3-256").update(s).digest("hex");

/** A stand-in key pair derived from a label: the same nodes, run after run. */
function fastKeypair(label) {
  const privateKey = _h(`key:${label}`);
  return { algorithm: "ML-DSA-65", publicKey: _h(`pub:${privateKey}`), privateKey };
}

module.exports = function fastCrypto(actual) {
  const h = _h;
  const pubOf = (priv) => h(`pub:${priv}`);
  const msgOf = (data) => (Buffer.isBuffer(data) || data instanceof Uint8Array ? Buffer.from(data).toString("hex") : String(data));
  const sign = (data, privateKeyHex) => h(`sig:${pubOf(privateKeyHex)}:${msgOf(data)}`);
  const verify = (data, signatureHex, publicKeyHex) =>
    typeof signatureHex === "string" && signatureHex === h(`sig:${publicKeyHex}:${msgOf(data)}`);
  const { canonicalTx, canonicalJson, shake256, computeTxId } = actual;
  return {
    ...actual,
    generateMLDSAKeypair() {
      const privateKey = nodeCrypto.randomBytes(32).toString("hex");
      return { algorithm: "ML-DSA-65", publicKey: pubOf(privateKey), privateKey };
    },
    mldsaSign: sign,
    mldsaVerify: verify,
    // Every wrapper that signs or verifies inside the real module, so none of
    // them reaches the real ML-DSA with a stand-in key.
    verifyWithAlgorithm: (message, sig, pub) => verify(message, sig, pub),
    signWithAlgorithm: (message, priv) => sign(message, priv),
    signTransaction(tx, privateKeyHex) {
      const t = tx.timestamp ? tx : { ...tx, timestamp: require("../../../shared/time").nowMs() };
      const signed = { ...t, signature: sign(canonicalTx(t), privateKeyHex) };
      if (!signed.tx_id) signed.tx_id = computeTxId(signed);
      return signed;
    },
    verifyTransaction: (tx, pub) => verify(canonicalTx(tx), tx.signature, pub),
    signBody: (fields, priv) => sign(shake256(canonicalJson(fields)), priv),
    verifyBodySignature(body, signature, publicKey, fields) {
      const payload = {};
      for (const f of fields) if (body[f] !== undefined && body[f] !== null) payload[f] = body[f];
      return verify(shake256(canonicalJson(payload)), signature, publicKey);
    },
    verifyCanonicalPayload: (payload, signature, publicKey) => verify(shake256(canonicalJson(payload)), signature, publicKey),
  };
};

module.exports.fastKeypair = fastKeypair;
