// Post-quantum primitives through one small interface, so the implementation can switch to
// native WebCrypto ML-KEM and ML-DSA when every browser ships them (spec section 9).
import { XWing } from "@noble/post-quantum/hybrid.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const kem = {
  name: "X-Wing (ML-KEM-768 + X25519)",
  keygen: () => { const k = XWing.keygen(); return { publicKey: k.publicKey, secretKey: k.secretKey }; },
  encapsulate: (pub) => { const r = XWing.encapsulate(pub); return { ct: r.cipherText, ss: r.sharedSecret }; },
  decapsulate: (ct, sk) => XWing.decapsulate(ct, sk),
  publicOf: (sk) => XWing.getPublicKey(sk),
};

// Every vault signature carries its own context string (FIPS 204 ctx), so no vault
// signature can ever verify as a TIP transaction, which uses the empty context.
export const CTX = Object.freeze({
  deviceCert: "tip-vault-device-cert-v1",
  vaultKey: "tip-vault-key-v1",
  request: "tip-vault-request-v1",
  receipt: "tip-vault-receipt-v1",
  grant: "tip-vault-grant-v1",
  header: "tip-vault-header-v1",
  library: "tip-vault-library-v1",
  tombstone: "tip-vault-tombstone-v1",
  place: "tip-vault-place-v1",
  checkpoint: "tip-vault-checkpoint-v1",
  witness: "tip-vault-witness-v1",
  account: "tip-vault-account-v1",
  selfLock: "tip-vault-self-lock-v1",
  change: "tip-vault-change-v1",
  resourceChange: "tip-vault-resource-change-v1",
  resourceSeq: "tip-vault-resource-seq-v1",
  seq: "tip-vault-seq-v1",
  rotation: "tip-vault-key-rotation-v1",
  allowance: "tip-vault-allowance-v1",
  uploadTicket: "tip-vault-upload-ticket-v1",
  linkStatement: "tip-vault-link-v1",
  linkPass: "tip-vault-link-pass-v1",
  dropRequest: "tip-vault-drop-request-v1",
  dropPass: "tip-vault-drop-pass-v1",
  comment: "tip-vault-comment-v1",
  // Billing with VP (VP's server/vault_billing.py AUDIT_SERVICE_CONTRACT).
  usage: "tip-vault-usage-v1",
  usageMonth: "tip-vault-usage-month-v1",
  billingStanding: "tip-vault-billing-standing-v1",
  billingDelete: "tip-vault-billing-delete-v1",
  serviceDelete: "tip-vault-service-delete-v1",
  payerDelete: "tip-vault-payer-delete-v1",
  deletionReceipt: "tip-vault-deletion-receipt-v1",
  vaultErase: "tip-vault-erase-v1",
  accountErase: "tip-vault-account-erase-v1",
  erasureCertificate: "tip-vault-erasure-certificate-v1",
});

const enc = new TextEncoder();
export const sig = {
  name: "ML-DSA-65",
  keygen: (seed) => ml_dsa65.keygen(seed),
  sign: (msg, sk, ctx) => ml_dsa65.sign(msg, sk, { context: enc.encode(ctx) }),
  verify: (s, msg, pub, ctx) => { try { return ml_dsa65.verify(s, msg, pub, { context: enc.encode(ctx) }); } catch { return false; } },
  // Plain FIPS 204 verify with the empty context, as TIP nodes do. Used only in tests that
  // prove a vault signature never passes as a TIP signature.
  verifyPlain: (s, msg, pub) => { try { return ml_dsa65.verify(s, msg, pub); } catch { return false; } },
};
