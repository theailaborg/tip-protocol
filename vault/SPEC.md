# TIP Vault, format and protocol, version 1 (draft for external review)

Status: draft, not frozen. Nothing in this document changes TIP consensus. Vault services run on their own machines, never on validators.

All encodings are UTF-8. `b64` is base64url without padding. `canon(x)` is canonical JSON: object keys sorted by UTF-16 code unit, no whitespace, only strings, safe integers, booleans, null, arrays and objects. `HKDF` is HKDF-SHA-256. `AES-GCM` uses a 96-bit nonce and a 128-bit tag. `||` is byte concatenation. `u64(n)` is an 8-byte big-endian integer.

## 1. Goals and non-goals

Goals: files encrypted on the owner's device; places that store them learn only padded sizes, timing and the owner's TIP-ID; any single stored copy can be restored with the owner's recovery code alone; storage can never slow consensus.

Non-goals for v1: hiding that a TIP-ID uses the vault; recalling plaintext a recipient already saved; proving continuous storage between audits (audits prove possession at audit time).

## 2. File key and header

For each file version the client draws a random 32-byte file key `fk`, a 32-byte `salt` and a 16-byte file id `fid`. A file key is never reused for a second version.

```
kc  = HKDF(fk, salt, "tip-vault commit v1", 32)     key commitment
pk  = HKDF(fk, salt, "tip-vault payload v1", 32)    segment key
khd = HKDF(fk, salt, "tip-vault header v1", 32)     header MAC key
```

Header (JSON):

```
core    = { v: 1, suite, seg, salt: b64, fid: b64, kc: b64 }
header  = core + { stanzas: [stanza...], mac: b64 }
mac     = HMAC-SHA-256(khd, canon(core) || "|" || canon(stanzas))
aad     = SHA-256("tip-vault core v1|" || canon(core))
objectId = b64(aad[0..18])
```

Suites: `tipv1-xwing-aes256gcm-1m` (seg = 1,048,576) and `tipv1-xwing-aes256gcm-4m` (seg = 4,194,304, used when the plaintext is over 1 GiB). Any other pair of suite and seg is rejected.

The core is immutable for a version. Stanzas may change; segments never do.

## 3. Body and segments

```
body      = u64(L) || plaintext || zero padding,  |body| = Padme(L + 8)
n         = max(1, ceil(|body| / seg))
segment i = AES-GCM(pk, nonce_i, body[i*seg .. min((i+1)*seg, |body|)], aad)
nonce_i   = 11-byte big-endian i || (0x01 if i == n-1 else 0x00)
```

Readers reject: a non-final segment whose ciphertext is not seg + 16 bytes; a final segment under 17 bytes or over seg + 16; a length prefix with `Padme(L + 8) != |body|`; any non-zero padding byte. Retries resend identical ciphertext; a changed plaintext is a new version with a new file key.

Padme(L): for L < 2 return L; E = floor(log2 L); S = floor(log2 E) + 1; unit = 2^(E - S); return ceil(L / unit) * unit.

## 4. Account keys

A random 32-byte account master key `amk` is wrapped once per passkey and once by the recovery code. The record holds a random 32-byte `salt`.

```
passkey wrap  : AES-GCM(HKDF(prf_output, salt, "tip-vault-key-wrap-v1|" || tipId), iv, amk, "amk|" || tipId || "|" || passkeyId)
recovery wrap : AES-GCM(HKDF(code_raw,   salt, "tip-vault-recovery-v1|" || tipId), iv, amk, "amk|" || tipId || "|recovery")
ownerKey      = HKDF(amk, salt, "tip-vault owner key v1|" || tipId)
identitySeal  = HKDF(amk, salt, "tip-vault identity seal v1|" || tipId)
kem secret    = AES-GCM(identitySeal, iv, xwing_sk, "kem|" || tipId)
```

The WebAuthn PRF input is the fixed string `tip-vault-prf-v1`, which no TIP signing flow uses. The passkey's relying party is the dedicated vault host. In browsers the AMK is imported as a non-extractable key except during setup and passkey enrollment.

Recovery code: 32 random bytes shown as 13 groups of 4 Crockford base32 characters (260 bits, the last 4 bits zero) followed by 4 hex digits of SHA-256(raw). Readers fold O to 0 and I, L to 1, and ignore case. Setup asks the person to type back two groups.

No password or passphrase opens the AMK.

## 5. Stanzas (who can open a file)

Owner stanza, symmetric, no public-key math:

```
kid  = "sym:" || b64(SHA-256("tip-vault owner kid v1" || ownerKey)[0..16])
kek  = HKDF(ownerKey, salt, "tip-vault owner wrap v1|" || kid)
wk   = AES-GCM(kek, iv, fk, kid)
```

Share stanza, X-Wing (draft-connolly-cfrg-xwing-kem-11):

```
kid  = "xw:" || b64(SHA-256(recipient_xwing_pub)[0..16])
(ct, ss) = X-Wing.Encaps(recipient_xwing_pub)
kek  = HKDF(ss, salt, "tip-vault wrap v1|" || kid || "|" || b64(SHA-256(ct)))
wk   = AES-GCM(kek, iv, fk, kid)
```

On first open a recipient replaces its X-Wing stanza with its own symmetric stanza, so no KEM stanza stays stored for long. Every opener recomputes `kc` and the header MAC before using the key. The stanza MAC only proves the writer knew `fk`; who may open a file is decided by owner-signed grants (section 8).

## 6. Per-place outer seal

Each stored copy is sealed for its place slot so copies differ byte for byte and one place cannot answer audits with another's bytes. The seal is not confidentiality.

```
sealKey(slot) = HKDF(fk, salt, "tip-vault place seal v1|" || slot)
stored_i      = AES-CTR(sealKey(slot), ctr = 0x00 || 11-byte i || 0x00000000, segment_i)
```

Anyone who can open the file can unseal any copy, so one copy restores without any service. Places never receive seal keys. The audit service receives them wrapped to its own X-Wing key and uses them only for audits and repair.

## 7. Audit tree

A stored copy is cut into 64 KiB blocks across segment edges (the last block may be short).

```
leaf_i = SHA-256(0x00 || u64(i) || block_i)
node   = SHA-256(0x01 || left || right)        an odd node is promoted unchanged
root   = SHA-256(0x02 || u64(blockCount) || top)
```

Audits pick k blocks from SHA-256 of an unpredictable seed and check each block's path against the root that the audit service signed for that place.

## 8. Signed statements

All signatures are ML-DSA-65 with a FIPS 204 context string. TIP transactions use the empty context, so no vault signature can verify as a TIP transaction.

| Statement | Signer | Context |
|---|---|---|
| device certificate | TIP-ID identity key | `tip-vault-device-cert-v1` |
| vault key entry | TIP-ID identity key | `tip-vault-key-v1` |
| request | device key | `tip-vault-request-v1` |
| receipt | device key | `tip-vault-receipt-v1` |
| grant | device key | `tip-vault-grant-v1` |
| header update | device key | `tip-vault-header-v1` |
| library state | device key | `tip-vault-library-v1` |
| tombstone | device key | `tip-vault-tombstone-v1` |
| place root | audit service | `tip-vault-place-v1` |
| checkpoint | key log | `tip-vault-checkpoint-v1` |
| witness cosignature | outside witness | `tip-vault-witness-v1` |

The device certificate is built by the identity side (TIP plugin or app) from a fixed template; it accepts only a device public key from the vault page, lasts at most 12 hours, and binds SHA-256 of the full identity public key.

## 9. Algorithm agility

Every header carries `suite`. A KEM change re-wraps file keys only. A bulk cipher change re-encrypts in the background under a new file key and a new version. Browser ML-KEM and ML-DSA move to native WebCrypto when every target browser ships them; the interface in `lib/pq.js` stays the same.

## 10. Requests

```
digest = "TIPVAULT-REQ-V1\n" || METHOD || "\n" || path || "\n" || b64(SHA-256(body)) || "\n" || ts || "\n" || nonce
headers: x-tip-vault-cert (b64 canon cert), x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig
```

Places reject a time more than 5 minutes off, a reused nonce, an expired certificate, or a certificate whose identity key does not match the TIP-ID's current key from a read replica.

## 11. Key directory and checkpoints

An append-only log (RFC 6962 hashing, RFC 9162 proofs) holds vault key entries, storage operator entries and library states. The log signs checkpoints `{ size, root, at }`; at least one witness outside The AI Lab verifies consistency with the previous checkpoint and cosigns. Clients pin the newest checkpoint they have seen, reject older ones, check their own key history at every unlock, and check a recipient's key against a fresh checkpoint before every share.

## 12. Deletion

A delete is an owner-signed tombstone. Places stop serving at once, purge after the delay (default 7 days), and keep tombstones forever. A tombstone always beats a pending repair. A legal hold blocks the purge and overrides the tombstone until released.
