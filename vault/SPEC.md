# TIP Vault, format and protocol, version 1 (draft for external review)

Status: draft, not frozen. Nothing in this document changes TIP consensus. Vault services run in their own containers; on a TIP node machine only within the deploy kit's limits.

All encodings are UTF-8. `b64` is base64url without padding. `canon(x)` is canonical JSON: object keys sorted by UTF-16 code unit, no whitespace, only strings, safe integers, booleans, null, arrays and objects. `HKDF` is HKDF-SHA-256. `AES-GCM` uses a 96-bit nonce and a 128-bit tag. `||` is byte concatenation. `u64(n)` is an 8-byte big-endian integer.

## 1. Goals and non-goals

Goals: files encrypted on the owner's device; places that store them learn only padded sizes, timing and the owner's TIP-ID; any single stored copy can be restored with the owner's recovery code plus a signed-in TIP-ID (places serve file bytes only to a request signed by a device the TIP-ID certified, so the code alone is not enough to download); storage can never slow consensus.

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

File record (name, type, exact size, tags), sealed once per version and stored beside the header:

```
rk     = HKDF(fk, salt, "tip-vault record v2", 32)
body   = u32(len) || canon(meta) || zero padding,  |body| in {1 KiB, 4 KiB, 16 KiB, 64 KiB, 256 KiB, 512 KiB}, the smallest that fits
record = { iv: b64(12 random bytes), ct: b64(AES-GCM(rk, iv, body, "record|" || fid)) }
```

Readers refuse a body of any other size, a length past the body, or a non-zero padding byte. The bucket hides the length of the file name; a thumbnail is padded the same way to 16 KiB or 64 KiB (`tip-vault thumb v1`).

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

The account record is signed with an account key derived from the AMK (`seed = HKDF(amk, salt, "tip-vault account sig v1|" || tipId)`, ML-DSA-65, context `tip-vault-account-v1`); `acct_pub` and an `epoch` sit in the record. A place stores a record only if it verifies under its own `acct_pub`; it replaces a stored record only if `acct_pub` is unchanged and `epoch` is higher. So only a holder of the same AMK can change a vault, a second setup can never overwrite one, and an old record cannot be replayed. Unlocking also checks that `acct_pub` is the account key derived from the unlocked AMK, and the sharing public key is rebuilt from the decrypted X-Wing secret rather than read from the record, so a place cannot serve a copy re-signed with its own key. Clients treat every validly signed record as a candidate, keep the one the vault key opens, and remember its `acct_pub`. Clients offer setup only when every place answers "no vault" (a busy or unreachable place never counts as no vault).

Known limit: replacing the recovery code or removing a passkey keeps the same AMK. Anyone who once held the old code and a copy of the old record still holds the AMK. Moving a vault to a new AMK (new owner key, every owner stanza re-wrapped) is planned and not built.

## 5. Stanzas (who can open a file)

Every stanza `iv` is exactly 12 bytes (96-bit AES-GCM nonce, drawn at random); readers and places refuse a header or own lock with any other length.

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

The shared header (stanza list and MAC) changes only through the file's history (section 13). On first open a co-owner or reader makes its own symmetric stanza and stores it beside the file as a signed "own lock" statement; it never touches the shared header. Openers look for their own lock first, then the header. Every opener recomputes `kc` and the header MAC before using the key. The stanza MAC only proves the writer knew `fk`; who may open a file is decided by its history.

## 6. Per-place outer seal

Each stored copy is sealed for its place slot so copies differ byte for byte and one place cannot answer audits with another's bytes. The seal is not confidentiality.

```
sealKey(slot) = HKDF(fk, salt, "tip-vault place seal v1|" || slot)
stored_i      = AES-CTR(sealKey(slot), ctr = 0x00 || 11-byte i || 0x00000000, segment_i)
```

Anyone who can open the file can unseal any copy, so one copy restores without any service. Places never receive seal keys. The audit service receives them wrapped to its own X-Wing key and uses them only for audits and repair.

```
label = "tip-vault audit seal keys v2|" || object_id || "|" || creator TIP-ID
(ct, ss) = X-Wing.Encaps(audit_xwing_pub)
k    = HKDF(ss, 32 zero bytes, label || "|" || b64(SHA-256(ct)))
wrap = { kem: b64(ct), iv: b64(12 random bytes), ct: b64(AES-GCM(k, iv, JSON(sealKeys), label)) }
```

The wrap is bound to one file and its creator, so a wrap made for one file cannot be presented for another.

## 7. Audit tree

A stored copy is cut into 64 KiB blocks across segment edges (the last block may be short).

```
leaf_i = SHA-256(0x00 || u64(i) || block_i)
node   = SHA-256(0x01 || left || right)        an odd node is promoted unchanged
root   = SHA-256(0x02 || u64(blockCount) || top)
```

Audits pick k blocks from SHA-256 of an unpredictable seed and check each block's path against the root that the audit service signed for that place.

The same tree over the unsealed segments (before the place seal) gives `unsealed_root`, which the creator signs in the receipt.

## 7a. Segment table and reading a file

Anyone who can open a file holds its file key and so can make new segments that open correctly under it (a reader, or a reader who was later removed and kept the key). The AEAD alone therefore does not show that bytes are the creator's. The creator signs, in the receipt, a table with one hash per unsealed segment:

```
t_i       = SHA-256("tip-vault segment v2|" || u64(i) || segment_i)       (segment_i before the place seal)
table     = t_0 || t_1 || ... || t_(n-1)                                   (32 * n bytes)
seg_table = b64(SHA-256("tip-vault segment table v2|" || u64(n) || table))
```

The table is stored beside the copy (`PUT` and `GET /v1/vault/objects/{id}/table`); the audit service copies it with each new copy, and a place refuses to complete a copy whose table or thumbnail does not hash to the receipt's `seg_table` and `thumb_hash`. It is small (32 bytes per 1 or 4 MiB segment, at most 512 KiB for a 64 GiB file).

A reader, for every file including its own:

1. checks the receipt (`v` 2) against the creator's device certificate and the creator's TIP-ID key valid at `created_at`, and that the object id, owner, suite, core hash, record hash, `n` and `stored_len` the place serves are the receipt's;
2. fetches the table and checks it hashes to `seg_table`;
3. for each segment: removes the place seal, checks `t_i`, and only then opens it with AES-GCM and releases its bytes;
4. at the end checks the total length against `stored_len`, the root over the unsealed segments against `unsealed_root`, and the thumbnail (if any) against `thumb_hash` before opening it.

So a stream to disk never receives a byte that was not checked against the creator's signature, and memory stays at one segment. This was chosen over per-block Merkle proofs (which also need data from the place) and over buffering the whole file (which does not fit 25 GB files); it costs one extra small request per download.

## 8. Signed statements

All signatures are ML-DSA-65 with a FIPS 204 context string. TIP transactions use the empty context, so no vault signature can verify as a TIP transaction.

| Statement | Signer | Context |
|---|---|---|
| device certificate | TIP-ID identity key | `tip-vault-device-cert-v1` |
| vault key entry | TIP-ID identity key | `tip-vault-key-v1` |
| request | device key | `tip-vault-request-v1` |
| receipt | device key | `tip-vault-receipt-v1` |
| change (one step of a file's history) | an owner's device key | `tip-vault-change-v1` |
| order (puts a change in the history) | audit service | `tip-vault-seq-v1` |
| library state | device key | `tip-vault-library-v1` |
| tombstone | device key | `tip-vault-tombstone-v1` |
| own lock (co-owner or reader) | that person's device key | `tip-vault-self-lock-v1` |
| account record | account key (from the AMK) | `tip-vault-account-v1` |
| place root | audit service | `tip-vault-place-v1` |
| checkpoint | key log | `tip-vault-checkpoint-v1` |
| witness cosignature | outside witness | `tip-vault-witness-v1` |
| key rotation | old key and new key of the audit service or the key log | `tip-vault-key-rotation-v1` |
| allowance statement | audit service | `tip-vault-allowance-v1` |
| usage batch, month statement | audit service | `tip-vault-usage-v1`, `tip-vault-usage-month-v1` |
| billing standing, deletion order | VP billing key | `tip-vault-billing-standing-v1`, `tip-vault-billing-delete-v1` |
| deletion countersignature, deletion receipt | audit service | `tip-vault-service-delete-v1`, `tip-vault-deletion-receipt-v1` |

The receipt (`v` 2) binds the object id, the creator, `core_hash`, the suite, `n` and `stored_len`, the record hash, the hash of the first header, the root of the unsealed segments (`unsealed_root`), the segment table hash (`seg_table`, section 7a) and the hash of the sealed thumbnail (`thumb_hash`, or null). A thumbnail is accepted only while the file is being stored. The creator's TIP-ID is part of the header core, so the object id depends on the creator, and a place accepts a direct upload only from the creator the header names. A receipt sent with a direct upload must be dated now. Statements the audit service relays (own locks, tombstones) must be dated after the creator's receipt and not in the future. Copies made by the audit service carry the creator's receipt, the first header and the whole history, and the receiving place checks every signature against the TIP-ID key that was valid at each statement's own time and replays every change, so a later key change does not break repair and a bad source place cannot pass on a forged header, owner or share.

Parsing. Every message that carries a signed statement (request bodies, the certificate header, place and audit-service answers, log entries) is parsed strictly, in the same value space as `canon`: a duplicate object key, a number with a fraction or exponent (`1.0`, `1e3`), `-0`, an integer outside the safe range (|n| > 2^53 - 1), a lone surrogate, nesting deeper than 64 or trailing data makes the whole message invalid. Signatures are always checked over `canon` of the parsed value, so a message two parsers could read two ways is refused rather than read one way (lib/util.js `parseStrict`). The client library needs `String.prototype.isWellFormed` for that check (Safari 16.4+, Chrome 111+, Firefox 119+); older browsers cannot run the vault page.

The device certificate is built by the identity side (TIP plugin or app) from a fixed template; it accepts only a device public key from the vault page, lasts at most 12 hours, and binds SHA-256 of the full identity public key.

## 8a. Rotating the audit service's and the key log's signing keys

A rotation is one statement, signed by the old key and by the new key (proof of possession), context `tip-vault-key-rotation-v1`:

```
rotation = { body: { t: "tip-vault-key-rotation", v: 1, service: "audit" | "keylog", old_key, new_pub, at, old_until }, sig, new_sig }
old_key  = b64(SHA-256(old public key)[0..16])
sig      = ML-DSA-65(old key, canon(body)),  new_sig = ML-DSA-65(new key, canon(body))
```

`old_until - at` is more than zero and at most 30 days (the overlap; default 7 days). Every holder keeps a key ring, one entry per key with the time it may sign from and until. A holder takes a rotation only if the old key is in its ring and valid at `at` and now, both signatures verify, and `at` is not in the future; the same rotation again changes nothing. During the overlap both keys are taken; after `old_until` the old key signs nothing new. Statements are checked against the keys that were valid at their own time (an order at its `at`, a checkpoint at its `at` and now, a request now), so history ordered under an old key keeps verifying after the key expires.

Audit service. `rotateKey` (or `VAULT_AUDIT_NEXT_KEY_FILE` at start) signs the rotation with the old key, keeps it in `keys.json`, sends it to every place (`POST /v1/vault/service-key`, signed with the old key) and to the key log (`POST /v1/dir/rotation`, `VAULT_KEYLOG_URL`), then signs everything with the new key. Places and the key log that missed it get it on every audit pass while the old key is valid. Places keep their ring in `audit-keys.json`; the audit service shows its ring and rotations in `GET /v1/coord/health` (`sig_keys`, `rotations`), which the vault page uses to check orders and allowance statements. After the overlap, set `VAULT_AUDIT_KEY_FILE` to the new key and remove the next-key file.

Key log. `rotateKey` (or `VAULT_LOG_NEXT_KEY_FILE` at start) appends the rotation to the log as an entry `{ kind: "rotation", rotation }`, under a checkpoint the old key signs and the witnesses cosign; every later checkpoint is signed by the new key. Checkpoint answers carry `rotations` (every key log rotation with an inclusion proof). A witness or a client whose ring does not verify a checkpoint looks for rotations inside that same checkpoint's tree (inclusion proof against its root), applies them, and accepts the checkpoint only if the extended ring verifies it; a client still needs its witness cosignatures. Witnesses require the old key to be valid now; a client catching up after a long time offline also takes a rotation whose overlap is over, since it sits inside a witnessed tree. Audit service rotations are recorded in the same log and listed with proofs at `GET /v1/dir/rotations?service=audit`.

## 9. Algorithm agility

Every header carries `suite`. A KEM change re-wraps file keys only. A bulk cipher change re-encrypts in the background under a new file key and a new version. Browser ML-KEM and ML-DSA move to native WebCrypto when every target browser ships them; the interface in `lib/pq.js` stays the same.

## 10. Requests

```
digest = "TIPVAULT-REQ-V2\n" || aud || "\n" || METHOD || "\n" || path || "\n" || b64(SHA-256(body)) || "\n" || ts || "\n" || nonce
headers: x-tip-vault-cert (b64 canon cert), x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig, x-tip-vault-aud, x-tip-vault-body (b64(SHA-256(body)))
```

A place checks the certificate and the signature over the headers, using the body hash in `x-tip-vault-body`, before it reads any body; it then reads the body (within the route's size limit) and refuses it unless it has that hash. Places allow 15 seconds for headers and 2 minutes for a whole request. Each service keeps its used nonces in memory, so after a restart it refuses any request signed before it started (a client simply signs again).

`aud` names the service the request is for (a place id, `audit` or `keylog`), so one place cannot replay a request at another. Places, the audit service and the key log reject a time more than 5 minutes off, a reused nonce, an expired certificate, or a certificate whose identity key does not match the TIP-ID's current key from a read replica. Places check the time and signature headers before reading a body, cap requests in flight per address, and charge audit-service copies to the owner's allowance.

## 11. Key directory and checkpoints

An append-only log (RFC 6962 hashing, RFC 9162 proofs) holds vault key entries, storage operator entries and library states. The log signs checkpoints `{ size, root, at }`; at least one witness outside The AI Lab verifies consistency with the previous checkpoint and cosigns. The log re-signs its current tree every few hours. Clients pin the newest checkpoint they have seen, reject older ones and ones more than 7 days old, count distinct witnesses (a repeated signature counts once), check their own key at every unlock and publish a new version if the log holds another, and check a recipient's key against a fresh checkpoint before every share. The log accepts a vault key entry only if it was made within 5 minutes and any device certificate on it is valid now. A witness handles one checkpoint at a time. The log counts reads (default 1,200 a minute per address) and writes (default 60) apart, so a page that reads while it sets up never runs out of writes.

Setup has two steps: the account record goes to places, then the vault's sharing key goes to the key log. If the second step fails, the vault exists but nobody can share with it yet. The page then never offers setup again: `setupStatus` (lib/directory-client.js) reports `none`, `half-done` or `done` from the places' records and the key log, and `publishVaultKey` finishes the key-log step (retrying a busy log and a version race), and does nothing when the log already holds the key. Readers check a shared file with each signer's TIP-ID key valid at that statement's own time (`keyOf(tipId, at)`), so a file shared before a key rotation keeps checking out.

Vault key versions go up one at a time: the log takes version `v` only if the highest version signed under the TIP-ID's current identity key is `v - 1` (they count again from 1 after the identity key changes). So a stolen device session can publish at most the next version, never one the owner cannot pass. An entry signed by the identity key itself is taken even when the TIP-ID has reached its cap of device-signed entries, so the owner can always publish a newer one. Clients take the highest version; when the owner checks its own key at unlock, the client lists every entry for another key (`foreign`, with version, date and whether a device or the identity key signed it) and the page shows a warning.

The log serves consistency proofs from any earlier size to a published checkpoint (or the size being cosigned), so a client pinned at a checkpoint the log has since trimmed from its list can still move forward. Clients require a majority of their configured witnesses by default.

## 12. Deletion

A delete is either a change in the file's history (section 13: the creator alone, or a request by one owner approved by a second owner) or, when the audit service is unreachable, the creator's own signed tombstone sent straight to each place. A place accepts a direct tombstone only for a file it holds, only from its creator, and only while the creator is still an owner. Places stop serving at once, purge a full delay (default 7 days) after they receive the tombstone, never from a date the signer chose, and keep tombstones forever. The audit service keeps a list of places that missed a tombstone and retries them on every pass until each confirms. Places answer audits for a deleted file with the tombstone; the audit service verifies it, stops repair for good and sends it to every other copy, so a deletion that reached any one place reaches all of them. A tombstone always beats a pending repair. A legal hold blocks the purge and overrides the tombstone until released.

## 13. File history: owners, sharing, deletion and CTID links

Each file has one ordered history. A change is signed by one owner's device key:

```
change = { t: "tip-vault-change", v: 1, object_id, seq, prev, by, at, ops: [op, ...] }   (1 to 8 ops)
prev   = seq 1: b64(SHA-256("tip-vault change start v1|" || object_id)); else b64(SHA-256("tip-vault change v1|" || canon(previous signed change)))
order  = { t: "tip-vault-seq", v: 1, object_id, seq, change_hash, at }  signed by the audit service
```

Owners send changes to the audit service, which accepts one only if it is signed by the device of the TIP-ID it names (the sender), dated within 5 minutes of now, next in order (`seq` and `prev`), and allowed by the rules below. It countersigns it, keeps it, and sends every copy the changes it is missing, in order, retrying unreachable copies on every pass. Places accept changes only from the audit service and only in order, and check again: the owner's signature at the change's own time, the audit service's order, the rules, that the change is not dated before the file was stored, and that it was put in order within 5 minutes of being made. One change at a time per file, so two owners cannot both take the next place; the second is asked to retry.

Limits that keep one owner from freezing a file: a history holds at most 1,024 changes and 8 MiB; past either, only changes that remove people or links (or the creator's own deletion) are taken, up to 256 more changes and 2 MiB, and the last 64 changes and 512 KiB of that reserve are for the creator's own changes, so other owners cannot use it up. A `header` operation counts as a removal only beside an operation that removes someone, and a header change must add or remove at least one lock. History size is counted one way everywhere (lib/state.js `logBytes`): the length of the JSON of every stored entry, change, certificate, order and header together, so a place never refuses a change the audit service accepted. A place always takes a change that only removes someone, whatever the size of the history. The audit service flags a place that refuses or misses changes (`lagging` on the copy, with the place's own `seq`), so owners and operators can see it. The audit service takes at most 200 changes a day from one signer to one file, removals exempt. History reaches places in pages well under their request size limit, a new copy receives it page by page, and a place charges a file's history to its creator's storage.

Clients compare a file's history across its places and the audit service (`compareCopies`): every head must lie on one chain of signed changes. A copy that is behind, or one whose head is on no branch of the others' history (a fork), is shown as a warning. The audit service caps unsolicited access: one sender may share files with, or add as owner, at most 500 people a day, and one person may be sent at most 200 a day.

Clients that open a file check that the header a place serves gives the requested object id and that the header and record are the ones in the creator's receipt; clients that check a shared file also check that the served header is the one the history names as current.

Operations and rules (lib/state.js, the same code in places, the audit service and clients):

- `share {to, kid}` and `unshare {to}`: give or end open-only access for a TIP-ID.
- `add-owner {to, kind, kid}` (`kind` is `person` or `org`) and `remove-owner {to}`. Owners open, share, add or remove owners, and ask to delete. The last owner cannot be removed. Only the creator can remove the creator. An owner's waiting deletion request ends when that owner is removed.
- `header {header_hash}` with the new header: the core cannot change; a lock that stays must stay byte for byte as it was (nobody can swap someone's lock for one they cannot open under the same id); a lock may be added only for a person the same change names; the header may hold only locks of current owners and readers; no current owner's or reader's lock may be removed.
- `delete-request`: from the creator it deletes at once. From any other owner it waits. `delete-approve {request_seq}`: a second owner approves; the approver must not be the asker, must not have brought the asker in or been brought in by them, directly or through someone they added, and the two must share no one who brought them in other than the creator, unless the approver is the creator. So one taken-over account cannot add a helper, or two helpers side by side, and delete. "Brought in" is read from a record of every introduction that is kept forever, so removing someone in the middle never cuts the chain. An approval must be its own change, never together with adding or removing owners, and only an owner who was already an owner when the deletion was asked for may approve it. `delete-cancel`: any owner ends a waiting request.
- `ctid-unlink {ctid}`: any owner removes a link (the CTID itself stays on the TIP network).
- `ctid {ctid, media_id}`: link a CTID made for this file; `media_id` is SHAKE-256 (32 bytes) of the file, the fingerprint the CTID's public record holds. Clients show a link as matching only after checking the record holds the file's own fingerprint.

An organization owner is an organization's TIP-ID; whoever holds that TIP-ID opens the file with the organization's own vault. An editor on that organization's Team roster (the TIP roster role `editor`) also manages the file for it: the editor signs the change (`by`) and names the organization (`as`), and every place, the audit service and clients check the roster at the change's own time (accepted and removed times), so a past change by someone who later left still checks out. The organization is the owner that acts: it is recorded as `added_by`, `requested_by` and so on, with the editor as `via`, and however many editors it has it counts as one owner when a deletion needs two. Editors open the file with a team lock of their own:

- `team-lock {org, to, kid}`: any owner gives a lock to a current editor of an owning organization. `team-unlock {to}`: any owner takes it back. An organization removed as owner takes its editors' team locks with it, and their locks leave the header in the same change.
- Places serve a file to a team-lock holder only while the roster says they are still an editor, so leaving the team ends access at once; the stale lock is cleared with `team-unlock`. Clients that do not hold every header check the history with `{ headers: false }`: every signature, every order and every people rule, so a place cannot label a file it made itself as coming from someone else.

The audit service keeps notices per TIP-ID for the VP Inbox, only for TIP-IDs that exist, one "shared with you" notice per file and sender (a repeat moves it up), and at most 20 from one sender: owners hear when an owner is added or removed and when a deletion is asked for, approved or cancelled; a person hears when a file is shared with them. VP reads them with its own relay token, only for a person signed in to VP.

### 13a. Consent: nobody gets a file they did not want (2026-12-17)

- A person a file is shared with may take themselves off it (a "leave"): one `unshare` naming themselves, with exactly the fields `at, by, object_id, ops, prev, seq, t, v`, at most 2 KB and no header operation. Their lock stays in the header, marked departed, and every owner's next header change drops departed locks.
- The audit service sends a leave only when every place that keeps the file lists `self-leave` in `features` on `GET /v1/vault/health`, so a place on an older engine never stalls.
- Each person chooses who may share a file with them or make them an owner: anyone, or nobody, and a list of blocked TIP-IDs (`GET` and `POST /v1/coord/sharing`, signed in as that person). The audit service refuses a `share` or `add-owner` against that choice, and refuses to send a file again to someone who took it out.
- The creator always stays an owner; letting go of a file is a deletion. So nobody can be left as the last owner of a file they never wanted.
- The vault page keeps a file someone else put in a vault under "Waiting for your OK" (no tile, no preview, nothing opened) until the person accepts it, which writes their own lock beside the file. Decline is a leave, or removing oneself as an owner.
- Operator switches: `VAULT_SHARING=on` and `VAULT_OWNERS=on` on the audit service. Both are off when unset, so a hidden button is never the only thing that keeps them off.

## 13a. Trash, restore, and deleting for good

Deleting a file moves it to Trash first. It stays there 30 days (`TRASH_MS`), then every place deletes it on its own.

- `trash`: the creator moves the file to Trash at once; so may the file's payer, named once by the creator with `payer {to}` (a file an editor added to someone's shared folder, section 19). A file its payer moved to Trash is restored by the payer only; its creator, still an owner, can download it until it is deleted. The change sets `trash = { by, at, seq, until }` with `until = at + 30 days`, worked out by lib/state.js from the change's own date, so nobody chooses or later moves the date.
- `delete-request {trash: true}`: any other owner asks; `delete-approve` by a second, independent owner (the same rules as section 13) moves it to Trash. A request without `trash` keeps its old meaning, deletion for good.
- `restore`: the creator restores at once. Another owner sends `restore-request`, and a second, independent owner approves with `restore {request_seq}`. `restore-cancel` withdraws a waiting request. A restore must be dated at least an hour before `until` (`RESTORE_CUTOFF_MS`), so a place whose clock runs a little ahead never deletes a file that was just restored.
- In Trash, places serve the file only to its owners and to editors of an owning organization. People it was shared with keep their access, unused, and get it back on restore. Nothing new is added (`share`, `add-owner`, `team-lock`, `ctid` are refused); removals still work.
- Only the creator deletes a file in Trash for good: a plain `delete-request`.
- Any change dated at or after `until` is refused. From `until` nobody is served the file. Each place keeps the bytes one more day (`TRASH_GRACE_MS`), then records a tombstone `{ history_seq, trash: true }` and starts its usual purge delay (section 12). A restore made before the cutoff that reaches a place after that tombstone brings the file back there, while its bytes remain. The audit service retries a copy that is behind the history every few minutes, not only on its audit pass.
- Every Trash operation is refused (503) unless every place that keeps the file lists `trash` in its health features, so an older place never turns a Trash approval into a deletion for good. Health reports `features.trash` only when every place has it.
- Only the owner who asked, or the creator, cancels a waiting restore. The creator's restore, and an approved restore, may use the reserve of a full history (section 13), like a removal. The audit service stops repair, records the bytes as removed (`source: "trash"`), tells every owner, and still sends the history to a copy that missed the trash change, so that copy deletes too. No new key is needed: the owner's signed change carries the date.
- Three days before `until`, every owner gets one notice (`trash_soon`, with `until`).
- A file in Trash still takes space, so it counts toward storage and the bill until it is deleted.
- Deletion for an unpaid bill (section 16) skips Trash; the 90-day hold already gave that time.

Deleting for good needs a fresh fingerprint or face check. A change that erases (the creator's plain `delete-request`, or `delete-approve` of a request without `trash`) and a direct tombstone (section 12) must be signed under a device certificate with the `erase` scope; a device's own tombstone must also be dated within 5 minutes of now, and the audit service accepts a tombstone learnt from a place only on the same terms. The TIP-ID side issues it only right after that check (lib/keys.js `eraseCertBody`), for the device key already in use, for at most 10 minutes; `verifyDeviceCert` refuses any certificate with that scope that lasts longer. The rule applies to changes dated from `VAULT_ERASE_CHECK_FROM` (an ISO date or milliseconds, set to the same value on every place and the audit service once VP issues these certificates; the code default `ERASE_CHECK_FROM` in lib/state.js is null, not enforced). Set it on the audit service no later than on the places, so a place never refuses a change the audit service took. So a stolen 12-hour session can move files to Trash, which is undone in one step, but cannot delete them for good.

## 14. Where copies live

A file is kept in two places by default (the target is the audit service's `copies` setting, `VAULT_COPIES`). An owner may ask for fewer, never more. One copy is the owner's choice, on any place; two copies is the most for now, at the same price. The audit service keeps the number the owner asked for, and a one-copy file is shown as "Kept in 1 place". A place that also keeps a separate backup meeting every rule in lib/places.js (another region, another account, deletion locked for at least 7 days, a restore tested within 92 days) is shown as "Kept in 1 place with a locked backup".

Operations switch. The AI Lab can switch the second copy off, for every place or only for files whose first copy is in named places (`second_copy`, `second_copy_off_for`), and can put places on standby (no new copies; also `standby: true` or `enabled: false` in places.json). It is set with the audit service's operations token (`GET` and `POST /v1/coord/ops`, header `x-tip-vault-ops`, hash in `VAULT_OPS_TOKEN_SHA256`) and kept on disk. With copy 2 off, a file is brought down to one place only where that place's backup qualifies; a file whose place has no qualifying backup keeps the copies its owner asked for. Copies already made stay and are still audited. When copy 2 is switched back on, every audit pass re-copies files that have fewer copies than wanted, at most `repairCopiesPerPass` copies (default 200) and `repairBytesPerPass` bytes (default 200 GiB) per pass; the rest wait for the next pass (`repair_waiting` on the file).

What owners see. Every file's status (`GET /v1/coord/objects/{id}`) carries `copy_state`, machine-readable for the vault page:

```
copy_state = { v: 1, state, text, target, healthy, live, regions, organizations, second_copy: "on" | "off", backup_locked }
state      = "kept"                 text "Kept in N places"                       (N >= 2 copies answered their last check)
           | "kept-one-backed-up"   text "Kept in 1 place with a locked backup"   (target 1, that place's backup qualifies)
           | "repairing"            text "Kept in 1 place, making a second copy"  (fewer copies than wanted answer)
           | "checking"             no copy answered its last check yet, none is lost
           | "at-risk"              no copy is left
           | "deleted"
```

The older `protected` field stays: "protected" needs every wanted copy (at least two) to answer, each with a different organization in a different region; "kept-2-places" two copies in two regions; "one-place-backed-up" one place with a qualifying backup; "one-place" one place by the owner's choice; otherwise "partial" or "at-risk". A one-place file is never labelled "Protected".

A place can be approved-only. It then keeps vaults and files only for TIP-IDs its operator approved, or for members of an organization it approved (from that organization's roster). It refuses everyone else's uploads and account records, and refuses copies the audit service relays for a creator it has not approved. The audit service asks such a place before placing a copy there and never copies to it for a creator it has not approved, even when no other place is left in the chosen regions. Operators approve and remove TIP-IDs with the place's admin token (`POST /v1/vault/admin/access`), and the list is kept on the place's disk. The page asks each approved-only place whether it keeps files for the signed-in TIP-ID and shows the others as needing approval.

### An organization's own node

An organization with a managed node can have its vault storage on that node. Such a place carries the organization's TIP-ID (`VAULT_NODE_ORG` on the place, `node_org` in the audit service's `places.json`) and keeps files only for accounts that store on that organization's storage. Those are the organization, its team, and the people and organizations it let in as guests.

VP decides who that is, because it already shares out the storage and the guest has to agree there first. It signs the organization's TIP-ID into the account's standing (`node_org`, section 16). The audit service repeats it in the account's allowance statement, and the place checks that signature. The place keeps no list and reads no roster. What counts is the account the file is billed to, so an editor from outside can add to a shared folder the organization pays for, and cannot use the place for files of their own. `GET /v1/coord/folder-places?folder_id=` tells that editor which places are on the folder owner's node, so the page uploads there and never to the editor's own organization's node.

The audit service tells such a place only about accounts that store there or once did, and keeps that list across restarts, so taking someone off always reaches it, even when the place was away. No other place is told whose node an account uses. The statement ends by itself after 7 days and is renewed every day, and every upload to such a place needs an upload ticket whatever `VAULT_REQUIRE_TICKET` says.

The audit service refuses an upload ticket, a request link upload or a copy for anyone else at such a place. For the accounts that do store there it uses the organization's places first and other places only when a wanted copy has nowhere else to go. When an account leaves, new files are refused at once and the files already there still open, download and delete. Such a place can never be switched to open.

## 14a. Audits: a rotating sample, and what they cost

The scheduled daily pass does not read every copy of every file. Each copy falls on one day of an N-day cycle (`auditCycleDays`, default 30) by `SHA-256(object_id || "|" || place_id) mod N`; on top of that a random sample of copies is audited every day (`auditSampleRate`, default 0.01), and a copy is always audited when its last audit failed (late or suspect) or is more than N days old. So every copy is checked at least once every N days, a failing copy every day until it is healthy again or lost. Files are worked on a few at a time (`auditConcurrency`, default 4), and each place has a budget of audit requests per day (`placeAuditRequestsPerDay`, default 20,000, or `audit_requests_per_day` on the place in places.json); a copy over the budget waits for the next pass and is not counted as a miss. A full pass over every copy (`auditAll`) stays available for tests and after an incident. The audit itself is unchanged: `k` blocks (`auditBlocks`, default 32) of 64 KiB, picked from an unpredictable seed, each checked against the Merkle root this service signed for that place (section 7). A copy goes late on its first failed audit, suspect on the second or when it has been failing for 72 hours (counted from its first failed audit), and lost on the third or when the place no longer has it; a lost copy is rebuilt elsewhere (section 14).

Request counts. With F files, C copies each (2 by default), N the cycle and r the sample rate, audits per day are about `A = F x C x (1/N + r)` plus follow-ups of failing copies. Each audit is one request from the audit service to the place, and the place reads at most `k` blocks: at most `k` ranged reads and `k x 64 KiB` (2 MiB at k = 32) retrieved from its storage, less for files under 2 MiB. For a million files: a full daily pass would be 2,000,000 audits, up to 64 million reads and about 3.9 TiB retrieved a day; the default sample is about 86,700 audits, up to 2.8 million reads and about 170 GiB retrieved a day.

Why. Cool storage tiers charge per read request and per GB retrieved, on top of the GB stored. A daily full pass would make audit cost grow with everything stored; the sample makes it grow with `F x C x (1/N + r)`, independent of file sizes (each audit is capped at `k` blocks), and the per-place budget caps it outright. With prices that are not measured here, the daily audit cost of one place is `A_place x (k x read_price + k x 64 KiB x retrieval_price_per_GB)`; keep it as named variables until each provider's price is confirmed. The price of the sample is detection time: a copy that silently lost its bytes is found within N days (plus two days to be declared lost), and during that time the file rests on its other copy. A copy whose place is gone answers 404 on its day and is marked lost at once. Repair reads the whole file once from a healthy copy.

## 14b. Places on object storage, and what they cost

A place may keep its bytes on Amazon S3 or Azure Blob Storage instead of its own disk (`server/store-s3.js`, `server/store-azure.js`, shared logic in `server/store-object.js`). Nothing above changes, and the place answers the same requests with the same bytes. On TIP node machines (plan of 2026-12-14), copy 1 is on S3 Standard in the node's region, and copy 2, which can be switched off, is on a cool tier (Azure Blob Cold or Cool, or S3 Glacier Instant Retrieval or Standard-IA).

Two prices set the layout. Azure Cold bills USD 0.18 per 10,000 write operations and a 90-day minimum. S3 Standard-IA and Glacier Instant Retrieval bill any object under 128 KB as 128 KB. A copy stored as one object per 1 or 4 MiB segment would pay a write per segment and turn every small part into a 128 KB object, so a place never does that.

Each stored file is three objects, whatever its size.

| Object | Holds | Tier | Written |
|---|---|---|---|
| `data/<id>` | all sealed segments back to back, segment i at byte i * (seg + 16) | the configured cool tier; the hot tier when under 128 KiB | once, when the file completes |
| `aux/<id>` | segment table, thumbnail and audit leaves, packed (magic `TVX1`, a JSON layout, then the bytes) | hot | once, when the file completes |
| `meta/<id>.json` | header, receipt, record, history, shares, state | hot | at upload start, at completion, and on each change |

Account records (`acct/`) and tombstones (`tomb/`) are small hot objects too. While a file uploads, its segments, table and thumbnail wait on the place's own disk and cost no cloud request.

The table below counts requests for a file of S bytes with part (or block) size P (default 32 MiB).

| Action | Cool tier | Hot tier |
|---|---|---|
| Upload and complete | 1 write when S <= P; otherwise ceil(S/P) parts plus 2 (S3: create and complete) or plus 1 (Azure: block list) | about 3 writes (record at start, aux, record at completion) and 1 or 2 reads that find nothing |
| Download | 1 ranged read per segment (n = ceil(S / seg)); the table and thumbnail come from aux, usually from memory | 0 to 2 reads |
| One audit of k blocks (section 14a) | k ranged reads of 64 KiB (an audit block is read in one request even across a segment edge) | 0 or 1 read (leaves) |
| Change to history or shares | none | 1 write |
| Purge after deletion | 1 delete | 2 deletes |

So a 1 GiB file is 1 cool object and 34 write requests on S3 (32 parts) or 33 on Azure, instead of 1,024 objects and 1,024 writes. On Azure Cold that is 33 x 0.18 / 10,000 = USD 0.0006 for the whole file. Daily audits at the default k = 32 read 2 MiB per copy per day; the read and retrieval prices of each tier are not fixed here and must be filled in (as named variables, the price per 10,000 cool reads and the price per GB retrieved) before any cost model uses them.

Several rules follow. One gateway owns a prefix; versioning and a lifecycle rule for old versions are required, because records are rewritten on every change; the 7-day deletion lock (section 14) is S3 Object Lock retention or Azure version-level immutability on `data/` and `aux/`, and the bucket keeps a locked version after a purge until its date; deleting a cool object before its minimum storage time (Azure Cool 30 days, Cold 90; S3 Standard-IA 30, Glacier IR 90) is billed to that minimum.

Encryption at rest in the cloud is a second layer only. Bytes reach a place already sealed with AES-256-GCM on the owner's device (sections 2 to 6). S3 writes ask for SSE-S3 explicitly; Azure Storage Service Encryption is always on. No cloud key manager (AWS KMS, Azure Key Vault) holds any vault key. Connectors refuse plain-HTTP endpoints, and buckets deny requests without TLS. Hybrid ML-KEM on a cloud's HTTPS endpoints is not relied on.

The place budget (`VAULT_PLACE_BUDGET_BYTES`, section 16) counts the same bytes on every backend: each stored file is charged its sealed size, record and history plus a fixed overhead, taken from the records the place keeps (in the bucket for S3 and Azure). Files still in the staging folder count from the moment their upload starts.

## 16. Storage allowance and billing with VP

Billing is USD 0.21 per GB a month on the most stored at any moment of the month, kept by VP (VP's `server/vault_billing.py`). This service keeps the usage ledger and enforces what VP decides. VP's statements are ML-DSA-65 over `canon(body)` with the context named below, the signature in base64 with padding (base64url is also taken); this service's statements to VP use the same encoding.

Allowance. A place no longer has one fixed quota per account. The audit service signs an allowance statement per account (context `tip-vault-allowance-v1`, base64url like every vault statement):

```
allowance = { t: "tip-vault-allowance", v: 1, tip_id, plan, read_only, max_bytes, standing_seq, hold_ends, issued_at, expires_at, node_org? }
plan      = "closed-test"   no standing from VP: max_bytes = the closed-test default (VAULT_CLOSED_TEST_BYTES, 10 GiB)
          | "paid"          VP standing included, active, grace or cancel_pending: max_bytes = min(VP's cap_bytes, VAULT_SIGNED_CAP_MAX_BYTES, 16 TiB), or the safety cap VAULT_PAID_SAFETY_CAP_BYTES when VP signs no cap
          | "hold"          VP standing hold_unpaid, hold_cancelled, deleting or deleted: read_only true
expires_at = issued_at + 7 days
```

The page fetches its own with `GET /v1/coord/allowance` (signed request, aud `audit`) and attaches it to `POST /v1/vault/objects` as `allowance`; the audit service also pushes every changed one to every place (`POST /v1/vault/allowance`, service signature) and retries places that missed it on every pass. A place checks the signature against the audit service's keys valid at `issued_at`, takes the newest per account, and applies it: a grant until it expires, a hold until a newer statement lifts it. Without a valid statement a place applies its closed-test default (`VAULT_DEFAULT_ALLOWANCE_BYTES`, formerly `VAULT_QUOTA_BYTES`), or refuses the upload when `VAULT_REQUIRE_ALLOWANCE=1`. Copies the audit service makes of existing files count toward `max_bytes` but are never refused for a hold.

Place budget. Separately, a place may have a total budget (`VAULT_PLACE_BUDGET_BYTES`). With `VAULT_PLACE_BUDGET_START_BYTES` it starts smaller and doubles each time the files would fill 80% of it, up to the total, before any upload is refused; health shows the current step as `storage.budget_now_bytes`. Past it, new uploads and new copies are refused with 507 and the audit service places the copy elsewhere; changes, removals and deletions are always taken. The health check reports `storage: { used_bytes, budget_bytes, full }`. The memory brake trips at `VAULT_BRAKE_RSS_BYTES`, else at 80% of the container's memory limit (cgroup `memory.max`), else at 1.5 GiB.

Hold (read-only). While VP's standing for an account is a hold, the audit service refuses `register` and any change with `share`, `add-owner`, `team-lock` or `ctid` made by that account (as `by` or `as`) or on a file it is billed for, and places refuse its new uploads, including uploads billed to it by its shared folders' editors. A file billed to someone other than its creator counts its payer's hold, not its creator's. Opening, downloading, removing people, unsharing, unlinking and deleting keep working.

Payers at places (place 0.9.0, feature `payer-ticket`). An upload ticket may name a `payer` (section 19). A place that lists `payer-ticket` checks such a ticket whatever its ticket switch, takes the upload against the payer's allowance (the statement attached is the payer's), keeps `payer` in the file's record, counts its bytes toward the payer (`usedBytes`: one's own files not billed to another, plus files billed to one), takes the payer from the audit service on the copies it makes, deletes the file for a deletion order only when the order is the payer's, takes a `payer` change in the file's history only for the payer it bills, lets that payer move the file to Trash and restore it, and takes the audit service's removal of an upload never put into its folder. A place without the feature never receives such a file: the audit service names a payer only for places that list it and makes second copies of such files only there. It also holds a payer upload to its ticket's `max_stored`, keeps it waiting for registration whatever its ticket switch (unregistered, it is erased after the usual window) (for at most 25 hours, the time the audit service keeps its bytes reserved), and runs the uploader's and the payer's checks one at a time. A ticket the audit service has withdrawn cannot be checked at a place without a call, so a place still takes an upload under it; such an upload is never registered and is erased when its 25 hours end, and the audit service keeps its bytes reserved until then. Owners' own uploads work the same at both.

Usage ledger. An append-only file (`usage.jsonl`) with one global series of seqs and no gaps; at most one add and one remove per object, billed to its payer: the creator's TIP-ID, or for a file an editor added to a shared folder, the folder owner's (section 19). A file's payer never changes, and its remove is billed to whoever its add was:

```
E = { seq, at_ms, tip_id, object_id, kind: "add" | "remove", bytes, source, plain_len_declared }
source = "register" | "census" | "history-delete" | "tombstone" | "billing-delete" | "trash" | "payer-delete"
```

`bytes` is the plaintext size the creator's receipt declares in `plain_len` (receipt v2 now carries it) when `Padme(plain_len + 8)` equals the stored body size, else the smallest plaintext size that pads to that body size, so a creator can under-declare by at most the Padme rounding (about 12%). An add is dated at the place's completion time (never before the receipt, never after now); a remove at the tombstone's acceptance, the history order's time, or the billing deletion. Files registered before the ledger existed are added once by the audit pass (`census`). Removals that fell due before the end of a month (Trash dates past) are made before that month is sent to VP, so they are dated in their real month. As a last resort no entry is dated into a month whose statement was already sent: an add moves to the start of the month after the last month sent, a remove to the last millisecond of that sent month (which changes no peak of the sent month and keeps the file out of the next one; VP's peak counts a remove dated exactly at a month's start inside that month, so the engine never dates one there). Every entry is checked against VP's intake rules before it is written (`vpEntryProblem`: `tip_id` a TIP-ID; `object_id` 8 to 64 of `A-Z a-z 0-9 _ -`, and object ids this service takes are 16 to 64; `kind` add or remove; `bytes` a whole number; `source` one of the list above), and one that fails is refused rather than written, so the usage push never stalls on it. VP's intake must accept every source above (`trash` and `payer-delete` included).

Usage batches, pushed to VP (`VAULT_USAGE_URL`, header `x-tip-vault-usage-token` = `VAULT_USAGE_TOKEN`, every 10 minutes):

```
POST { statement: { body: B, sig }, entries: [E...], months: [M...] }
B = { t: "tip-vault-usage", source, from_seq, to_seq, count, entries_sha256, issued_at }      context tip-vault-usage-v1
entries_sha256 = SHA-256 hex of canon(entries); from_seq = VP's cursor + 1; at most 5000 entries
M = { body: { t: "tip-vault-usage-month", tip_id, month, start_bytes, peak_bytes, peak_at, end_bytes, to_seq }, sig }   context tip-vault-usage-month-v1
```

Each batch is signed at send time. VP answers 200 with its cursor; 409 with `cursor` (a gap, or issued too long ago) makes the service resend from VP's cursor, signed again; 503 is retried with backoff. Month statements for the month just ended are sent with the first push after 00:00 UTC on the 1st and before 05:50.

Standing, from VP: `POST /v1/coord/standing` with `{ body: { t: "tip-vault-standing", tip_id, state, since, hold_ends, cap_bytes, seq }, sig }`, context `tip-vault-billing-standing-v1`, VP's billing key (`VAULT_BILLING_PUB`, hex or base64). The newest `seq` per TIP-ID wins; the same statement again answers `duplicate`; an older seq, or another body under the same seq, answers 409 with the seq held. The answer carries the account's allowance. A state change pushes the new allowance to every place.

Deletion orders, from VP: `POST /v1/coord/billing/delete` with `{ body: { t: "tip-vault-billing-delete", order_id, tip_id, reason, hold_start, hold_end, invoices, at, dry_run }, sig }`, context `tip-vault-billing-delete-v1`. `dry_run` is a boolean inside the signed body; a missing `dry_run` means a dry run, and any other type is refused (400). VP sends `dry_run: true` until the founder switches deletion on. Taken only if VP's billing key signed it, `hold_end >= hold_start + 90 days`, `hold_end` is not in the future, the latest standing this service holds for the account is a hold ending at `hold_end`, and this service received that unbroken hold within 2 days of `hold_start`. The order covers every file the account created. Dry run is the default, and it ends only when both sides say so: VP's signed order carries `dry_run: false` AND this service runs with `VAULT_BILLING_DELETE_LIVE=1`. If either says dry (or the order has no `dry_run`), nothing is deleted and the answer lists the files, their places and receipts marked `dry_run`. Changing the flag after VP signed breaks VP's signature (401). Live, for each file the service signs

```
{ t: "tip-vault-service-delete", v: 1, object_id, tip_id, order_id, order_sha256, at }      context tip-vault-service-delete-v1
order_sha256 = SHA-256 hex of canon(order body)
```

and sends `DELETE /v1/vault/objects/{id}` with `{ billing_order, service_delete }` to every place holding it. A place deletes only with both: VP's order (VP's billing key, `VAULT_BILLING_PUB` at the place, signed with `dry_run: false`, for the account this file is billed to (its payer, else its creator), a hold of at least 90 days that has ended) and the audit service's countersignature for this file and this order, dated now; it keeps both as the tombstone and purges after the usual delay. Places that missed it are retried every pass. Every owner of an affected file gets a signed deletion receipt (`{ t: "tip-vault-deletion-receipt", v: 1, order_id, owner, billed_tip_id, reason, objects, count, dry_run, at }`, context `tip-vault-deletion-receipt-v1`) as a notice and in the answer. The same order again returns the same answer and does nothing twice; another order under a used id is refused.

Co-owner notices. On hold day 1 and day 80 (day 1 starts at `hold_ends - 90 days`) every co-owner and team editor of a file the held account created gets a notice `co_owned_file_deletion` ("A file you co-own will be deleted on YYYY-MM-DD"), once per hold; after a gap only the latest due one is sent.

## 16a. Two copies at most, and upload tickets

The price pays for two copies, so a file is kept in at most two places. The audit service caps the copies it makes at two (`COPIES_CAP`); its environment cannot raise that, only code that builds the service (the tests use three to exercise repair). Health reports `features.max_copies`. A paid third copy needs a price first; until then the vault page offers a way to contact The AI Lab.

An owner's device sends only the first copy, and only with an upload ticket: `POST /v1/coord/ticket {object_id, place_id}` returns `{ t: "tip-vault-upload-ticket", v: 1, object_id, place_id, owner, issued_at, expires_at }` signed by the audit service (context `tip-vault-upload-ticket-v1`), for one hour. One file gets one place: the record of a ticket stays 8 days (past a place's 24-hour upload window and the 7 days below), so asking for another place in that time is refused (409), and so is a ticket for a file already kept; registering at the ticket's place still works after its hour. Records are kept on disk, so a restart cannot hand out a second place. With tickets on, a place keeps a file its owner's device stored only once the audit service has read it in (registration); one nobody registered within 7 days is erased, so no place keeps files that no bill counts. A place with `VAULT_REQUIRE_TICKET=1` refuses a direct upload without a valid ticket for that file and that place, and an audit service with the same switch registers a file only at its ticket's place. Every other copy comes from the audit service. Turn the switch on at the places and the audit service only after the vault page sends tickets.

Giving up an upload (place 0.9.0, feature `upload-abort`). The creator's device may give up its own upload that never finished (`POST /v1/vault/objects/{id}/abort`, its normal signed request; client `abortUpload`): only while the file is still uploading, never completed or registered, and only by its creator. The place deletes it at once, freeing its upload slot (3 at a time) and its bytes; no tombstone is kept, since nothing was ever stored for anyone. A finished file is deleted the ordinary way.

## 17. The audit service's store

The audit service keeps its records in one SQLite database (`audit.db`, Node's built-in `node:sqlite`, WAL) in its data folder, behind `coordinator/repo.js`: files (indexed by owner, by payer and by Trash date), per-person documents (notices, sharing choices, recent shares), upload tickets (indexed by owner, by payer and by expiry) and small service settings. No request reads every file: the audit pass walks files in pages of 1,000 ids, billing notices and orders read one account's files through the owner index. On first start it imports the JSON files of earlier versions once, in one transaction. Moving to PostgreSQL replaces this one module.

Writes use `synchronous = FULL`, so a change the audit service has countersigned is on disk. Rolling back to a version that keeps JSON files: stop the audit service and run `node coordinator/export-legacy.js /data` in its container first. It writes every record to the files that version reads and marks the database; when this version starts again it imports those files once more, so nothing done before or during the rollback is lost. Corrupt JSON files are counted and logged at import.

## 18. Folders, logical files and versions

A logical file keeps one identity across its versions; each version is an ordinary stored file (an object, sections 2 to 16, billed and copied as before; every version is kept unless the person removes it). A folder holds folders and logical files. Ids are 16 random bytes (base64url).

Each folder and logical file has a random item key. Its name is sealed on the device with AES-256-GCM under that key, padded to 256 or 1,024 bytes (a name of up to 1,020 bytes), bound to its kind and id; the item key is wrapped under the person's owner key (lib/resource-crypto.js). Servers see ids, parents, version ids, sizes and times, never a name. Sharing a folder (next phase) adds an X-Wing wrap of the same key per member.

Changes (`tip-vault-resource-change`, context `tip-vault-resource-change-v1`) are signed by the device of the person who sends them, dated within 5 minutes, and put in order by the audit service (`tip-vault-resource-seq`): `create {parent, name, key[, object_id]}`, `rename {name[, key, skey]}`, `move {parent}`, `version-add {object_id}`, `version-select {object_id}`, `trash`, `restore` (lib/resources.js). An item's owner changes it: its creator, or the shared folder's owner for an item an editor added (section 19). Apart from that, an editor of the shared folder it sits in makes the changes section 19 allows, and a member accepts or leaves a shared folder; who else reads an item is set by shared folders (section 19). The audit service checks that a parent is the person's own folder, that no folder goes inside itself or deeper than 64, and that a version is a stored, undeleted file the person created. Adding items is refused during a billing hold; moving, renaming and restoring are not.

Rules the audit service holds for each person: one person's changes are applied one at a time, so two moves cannot together make a loop; a folder with what it holds goes at most 64 deep; a change carries at most one sealed name; a version (on create, version-add and version-select) is the person's own stored file, not in Trash, not being deleted, and a version of no other logical file; at most 200,000 folders and logical files, and 20,000 changes or 256 MiB of change history a UTC day. On the device each history is checked before a restore: every change signed by a device of its author, numbered and countersigned by the audit service, each following the last.

Trash for folders: the device moves the folder and every kept version of every file in it to Trash together (file Trash, section 13a, with its 30 days and its erase rules); Restore brings them back together. A file moved to Trash goes with all its versions.

`GET /v2/coord/children?parent=&after=` lists a folder in pages of 200; `GET /v2/coord/space/changes?after=` gives each changed item once, with the person's change number, so another device catches up; `GET /v2/coord/resources/{kind}/{id}?history=1` returns the signed history. Point-in-time restore is worked out on the device from each file's history (`restorePlan`) and applied as `version-select`; it covers the folder and every folder inside it, and skips items in Trash and versions no longer kept changes; files added after the moment stay.

## 19. Shared folders

A person shares a folder they made with other TIP-IDs. Each member is a viewer or an editor. A viewer opens everything in the folder, the folders inside it and what is added later. An editor also adds files and folders anywhere inside it, uploads new versions of its files, and renames and moves items inside it. The invitation names the role before the person accepts.

Keys. Sharing gives the folder a random 32-byte scope key with an epoch (1 for a first sharing). The owner keeps it wrapped under their owner key (`owner_wrap`, AES-256-GCM, `v: 2`, bound to the folder and the epoch). Wraps made by earlier releases (`v: 1`) are bound to the folder only; a device takes one only for epoch 1, and for a higher epoch only to open what is there and make a bound key (below), never to seal anything new, so an audit service cannot pass an old key off as a newer one. A page of an earlier release cannot open a bound wrap and fails closed. Each member receives it in an X-Wing (ML-KEM-768 + X25519) envelope to their sharing key, bound to the folder, the member and the epoch. Every folder and logical file inside carries its own item key wrapped under the scope key of one epoch (`skey`, naming the folder and the epoch), so a member opens names; the server holds only sealed names, wraps and envelopes. File contents reach members through ordinary file shares (sections 4 and 6), which places already enforce.

Changes on the shared folder (lib/resources.js): `share-open {owner_wrap[, prev]}`, `share-close`, `member-invite {to, role, wrap}`, `member-role {to, role}`, `member-remove {to}`, `scope-rotate {owner_wrap | owner_env, chain, wraps[, drop]}`, `owner-wrap {owner_wrap}`, `scope-wrap {skey}` by the owner; `scope-rotate` with `owner_env` by an editor when a key is owed; `member-accept {future: true}` and `member-leave`, signed by the member about themselves, one per change. Roles are `viewer` and `editor`. At most 256 members; one person receives at most 20 folder invitations a day. A folder is shared in a change of its own, never together with a move. A shared folder never sits inside another: a folder inside a shared folder cannot be shared, a folder holding a shared folder cannot be shared or moved into one.

Roles. The owner sets the role when inviting and changes it later with a signed `member-role`; the member gets a `folder_role` notice. Only the owner invites, removes, changes roles and stops sharing; the owner, or an editor while a key is owed, makes a new key. An editor, while their role is editor and they have accepted, may:

- add a folder or a logical file anywhere inside the shared folder. The editor's device creates it as its creator, with its key wrapped under the editor's owner key and, in the same change, under the folder's newest key (`create` then `scope-wrap`; the audit service refuses an editor's item without it). It sits in the owner's folders: listed, numbered and counted (200,000 items) with the owner's, while its creator stays the editor;
- add a version to any file inside (`version-add` of a file the editor stored), and make any version the file already has current again;
- rename and move items inside the shared folder, never the shared folder itself, never out of it. A rename by an editor of someone else's item keeps its item key; only the item's creator or the owner gives an item a new key (a rename with `key`/`skey`), and an editor wraps (`scope-wrap`) only an item they added or one with no folder wrap yet, so an editor can never make someone else's item unreadable;
- move to Trash an item they added, and restore an item they moved to Trash. The owner moves any item to Trash and restores any; nobody else does.

Limits on editors: one editor adds at most 20,000 items to one shared folder (counted for good, Trash does not give them back), and no editor adds anything once the owner's vault holds 90% of its 200,000 items, so editors never fill the owner's vault; the owner still adds.

The audit service checks every change on an item inside a shared folder against who signed it, their role and membership at that moment, and that the item and any new parent sit in that shared folder. Viewers change nothing but their own membership. With editors switched off an editor acts as a viewer, and `editor` cannot be given.

Files an editor adds. A file is a stored object of its creator, who is its first owner (section 13), but the folder's owner pays for it: it counts toward the owner's storage, allowance and bill (section 16), never the editor's, and an editor needs no storage plan of their own to contribute.

Tickets. The editor's device asks for an upload ticket naming the folder and the file's size (`POST /v1/coord/ticket {object_id, place_id, folder_id, bytes}`; without `bytes` it is refused). For an accepted editor of the shared folder that folder sits in, the ticket names the folder's owner as `payer` and the most the file may be stored at (`max_stored`), and the answer carries the owner's allowance statement, which the upload attaches. The audit service names a payer only for a place that lists `payer-ticket`, and a ticket asked again for the same file never changes its payer or folder. It reserves the file's size against the owner's room from the ticket until the file is registered or its upload window (25 hours) closes. It refuses ("This shared folder's owner has no storage room right now.") while the owner is on a hold or the file, with what is reserved and waiting, would not fit the owner's allowance, and so does any editor's addition to the folder. It counts the way places do: each file at its stored size plus the same per-file overhead (`OBJECT_OVERHEAD`, 96 KiB, lib/format.js); a registered upload counts at the stored size its receipt and the place agree on, never at the plaintext size the editor's device declares, and its bill is from the stored size too (a declared `plain_len` is used only when it pads exactly to that size, section 16); places alone also count a file's record and history and keep counting a deleted file until they purge it, so a little room is left for those. One editor may have at most 2 GiB waiting to go into one shared folder (tickets and files not yet in it), or less under the owner's limit for them. The owner may set an editor's storage limit with the role (`limit_bytes` on `member-invite` and `member-role`; none by default): the files the editor added there that the owner still pays for, plus what is waiting, counted as above. An editor's items and new versions together count toward the 20,000 items an editor adds to one folder. Someone who stops being an editor (removed, leaves, made a viewer, dropped from a new key, or the folder stops being shared) loses their open tickets for the folder, so an upload under one is never registered. Registration is refused unless the place bills the file to the account the ticket names (or, without a payer, its creator).

Into the folder. Before it goes into the folder, the file's history names the owner as its payer: the creator signs `{ op: "payer", to }` once (`createFileEntry` and `addVersion` do it), and the audit service and places take only the payer the file is billed to. Until then the file is shared with nobody (share, add-owner and team locks are refused) and goes only into the shared folder its ticket named, by that editor. It is billed to the owner from the moment it goes in (`create` or `version-add`), dated when it was stored but never before the current billing month began; the folder change and the billing hold the file's lock together, and at every start the audit service bills any waiting file a folder item already points at. A file not put into its folder within a day is put in after all if an item points at it; else removed, billed to nobody, with a signed statement (`{ t: "tip-vault-payer-delete", v: 1, object_id, payer, at }`, context `tip-vault-payer-delete-v1`), which places take only if nobody but its creator has or ever had it (the file's history records whether it was ever shared, `shared_ever`). Since nobody can be given the file before it is in its folder, that always holds; if a file's history says otherwise (only an altered store), it is logged and counted in health (`payer_unremovable`), never billed to its creator, and two days later removed with `grace: true`: places then stop serving it at once and keep its bytes 30 days before they purge them. Health also shows `payer_pending`, how many payer uploads wait to go into their folder. What waits to go in is read from the files themselves (the audit service's file records name the payer and the folder while a file waits), so a deleted or attached upload stops counting at once and a restart changes nothing. A ticket the audit service withdraws (when its editor stops being one) registers nothing and keeps its bytes reserved until its upload window closes, so withdrawing never makes room to fill again; it is never given again.

After that it stays billed to the owner for as long as it is kept: moving it out of the folder, stopping sharing or removing the editor changes nothing. The editor's own billing never reaches it: a hold on the editor does not stop their additions or the folder's shares of it, and a deletion order for the editor leaves it alone (places refuse one too). A deletion order for the owner deletes it with the owner's own files (orders read both the owner's own files and the files billed to them), and the editor gets the deletion receipt as an owner of it. File statuses carry `payer`, and file items carry the `payer` of their current version, so the page can say whose storage a file uses.

Trash. The payer may move the file to Trash alone (`payerTrash`), without being an owner and without the creator's approval. Trash rules are the ordinary ones (section 13a): 30 days, then every place deletes it on its own on that date and the bill ends then; its owners get the usual Trash notices. Once the payer moved it to Trash, only the payer restores it (`payerRestore`); nothing moves its bill to anyone else. Its creator, still an owner of the file, can download it until it is deleted for good.

So that the folder keeps working when the editor is away or gone, the editor's device makes the folder's owner an owner of it (`add-owner`, where owners are switched on; otherwise a share) and shares it with every member and invitee. A share from the owner or an editor to the folder's people, and an editor making the owner an owner, are part of the folder: no per-file notice, no daily share limit, and the owner takes them whatever their general choice (blocking the editor still counts). The editor keeps every right of a creator over the file itself, including deleting it, which takes it from the folder for everyone and ends the owner's bill for it. Shared folders belong to one person: an organization's TIP-ID does not make folders (folder changes have no `as`), so an organization never owns or pays for a shared folder.

What each device owes, and settling it. Only an owner of a file can share it, so file shares are settled by the devices of the file's owners. `GET /v2/coord/scopes/{root}/owed?after=&since=` (or `?object=` for one file) tells the asking owner or accepted member, a page of 200 items at a time, with those items themselves (so the device checks their folder wraps in the same request), for every kept version they are an owner of: who of the folder's people (and its owner) cannot open it yet (`grant`, as `owner` for the folder's owner where owners are switched on, else `reader`), and who left the folder and can still open it (`take`). A person who took one file out of their vault themselves, or does not take files from the sender, is left out. The page calls `settleScope` (or `settleAll`) when the vault opens: a new key is made if one is owed (by the owner, or by an editor), the owner takes in a key an editor made for them, items whose folder wrap is missing, names another shared folder (an item the owner moved between two shared folders) or does not open are wrapped again where the device can (the owner for any item it can open, anyone for an item they created; one nobody reachable can open is reported as `broken`), and every device makes the shares and take-backs it owes, up to 7 people per file change. A person whose sharing key cannot be found is reported and tried again next time.

Watermarks. `since` is the device's watermark, the `upto` the route returned at its last settle with nothing left failed: only items changed after it are looked at, unless the folder's people changed after it (the audit service keeps the change number of the folder's last membership or key change), when every item is looked at again; a watermark more than a day old is not used. The client keeps watermarks in memory, or in a store the page gives (`settleMarks(localStorage)` keeps them under the SHA-256 of TIP-ID and folder id). Changes to a file alone (an owner added or removed elsewhere, a restore from Trash) are found by the daily full look. Requests per vault opening, settled: 1 for the list of shared folders (more past 500) plus 1 per shared folder, plus 1 per 200 items changed since, plus 2 per file change owed and 2 per wrap. Cost line: (vault openings) x (1 + shared folders per person) requests, unit cost not yet measured. Because the owner is an owner of what editors added, the owner's device alone keeps a new member's access complete even when an editor never comes back. A new member opens a file once one of its owners' devices has settled.

A new key when someone leaves. When a member is removed or leaves, the folder needs a new scope key, since the person kept the one they had. `scope-rotate` carries a new random key wrapped for the owner (`owner_wrap`, v 2, from the owner; or `owner_env`, an X-Wing envelope to the owner's sharing key, from an editor) and for every remaining member, invitees included (`wraps`, exactly the remaining members), and the key before it sealed under the new one (`chain`, AES-256-GCM, bound to the folder and both epochs). The epoch rises by one. It is taken only while a key is owed (or, from the owner, once for a folder with an unbound wrap above epoch 1), so two devices never rotate twice for one departure. A member whose sharing key cannot be found (the lookup says there is none; a passing failure stops the key instead) is dropped from the folder in the same change (`drop`), and the owner gets a `folder_dropped` notice naming them, so one missing key never keeps everyone waiting. An editor may make an owed key while the owner is away; the owner's device opens it with the owner's sharing key and turns it into the owner's own wrap (`owner-wrap`) at its next settle; `allScopes` shows `key_waiting` until then. Remaining members open older items by walking the chain down from the newest key; a person who left never receives a key after the one they had, so the chain gives them nothing. When the owner removes someone, the owner's device rotates in the same change (`removeMember` with the owner key and the members' sharing keys). When a member leaves on their own, or an earlier release removes someone, the folder is marked `rotation_pending`; while editors are on, the audit service then refuses anything that would seal new data for the folder (creating or moving an item into it, wrapping an item, renaming, adding a version) with 423 until a new key is made, which `settleScope` does on the next opening by the owner or an editor. An add refused with 409 (a newer key) or 423 is tried again with a fresh key a few times; if it still fails, the error names the stored file that has no folder entry yet, so the page retries or removes it. A wrap (`skey`, or the new wrap a rename carries) must name the shared folder the item sits in after the change and its newest epoch, so nothing is sealed for an older key once a newer one exists. A rename of an item whose folder wrap is older than the newest key, or names another shared folder, must seal the name under a new item key, with a new folder wrap and, from its creator, a new owner-key wrap (from the owner the creator's wrap is dropped and the creator opens it through the folder); the audit service refuses such a rename without a new key, so only the creator or the owner renames it. Stopping sharing keeps the last key (`past`, under the owner's key, with its chain) for the owner; sharing again carries it into the new chain (`prev`), so everything inside still opens without rewrapping. A folder stopped by an earlier release has no `past`; sharing it again takes its last key from its own signed history (checked against the audit service's key when the page gives it) and carries that one key into the chain. Stopping sharing first takes every file of the folder back from every member and everyone who left, on the owner's device (`stopSharing` with places, through `owed?closing=1`), for files the owner is an owner of; a file an editor added while owners were off is taken back by that editor's device only by Share on the file. Remaining members get no notice for a new key; a removed member's invitation notice goes, as before.

What a removed member can and cannot read. They keep what they already saw: files they saved, the scope keys up to the epoch they left at, and the item keys they opened, which open those items' names as they were. They get nothing added or renamed after: new items, new names and new versions are sealed under keys they never receive, the audit service no longer serves them anything in the folder, and every device that owns a file in it takes their file shares back when it settles (`gone`, the people who left, kept for that; past 1,024 the oldest drop off the list, and their file shares are then taken back only by Share on each file). File contents they already downloaded and file keys they held stay theirs (section 13).

Reading (coordinator): the owner reads everything; a person invited to or belonging to the shared folder reads every item in it (`GET /v2/coord/scopes/{root}/items`, `children`, `resources`): an invited person sees what they are asked to accept, and no file opens for them before they accept, since file shares wait for their OK. Histories stay with the item's creator and the folder's owner, and a member sees the member list with roles, the epoch, the key chain and `rotation_pending`, without anyone's envelope but their own. `GET /v2/coord/scopes` lists a person's invitations and shared folders (`scopes`, each with `role`, `epoch`, `rotation_pending`) and the folders they share (`owned`, with `rotation_pending` and `key_waiting`), 500 of each a page (`next` and `owned_next`, sent back as `after` and `owned_after`). Items carry `scope_root`, the shared folder they sit in. On a device, a replayed history accepts a change only from the item's creator, its owner, a member listed in the history at that point, or an accepted editor of the shared folder at that time (read from the folder's own history). Each item records the shared folder it sits in (an indexed column kept on every change and move), so a read checks one row and a membership, never a walk.

Consent. An invitation is refused when the person takes files from nobody or blocked the owner. An invited person can see what the folder holds and could open it, as with a single shared file waiting for an OK; nothing is added to their vault before they accept. A member accepts once for the folder; files the owner and its editors add later are part of that consent and are taken in on their device, and per-file "shared with you" notices are replaced by the folder's one invitation notice. Shares within the folder do not count toward the daily share limits, and leaving a file of a shared folder does not stop it being sent again later, unless the person took that one file out themselves. A member who leaves is told to the owner.

Trust. The audit service enforces roles and membership; members do not receive the folder's signed history, so what the folder holds and who may change it is as the audit service serves it, while file contents are still checked against each file's own signed history. A dishonest audit service could withhold a new key's change, serve an older state of the folder (an older epoch) so that a device seals new items for a key a removed member kept, or keep serving a removed member; a device cannot detect that without the witnessed heads planned in section 15. Owner wraps are bound to their epoch (v 2) and member envelopes are taken only for the newest epoch, so an older key cannot be passed off as the newest; what remains is a rollback of the whole folder to an older state, which only the witnessed heads would show.

Switch: `VAULT_FOLDER_EDITORS=on` at the audit service; off by default (also when the service is built in code, `allowEditors`); health lists `folder_editors`. A new key on removal (`scope-rotate`) is taken either way, because it is a security fix and changes nothing for earlier pages: they keep wrapping with the newest epoch they read. Refusing additions while a key is owed applies only with editors on, because a page of an earlier release cannot make a new key and would otherwise be stuck after any removal. Scopes made by earlier releases (viewers only, epoch 1, unbound owner wrap) keep working unchanged; one shared again by an earlier release (unbound wrap above epoch 1) is given a bound key at its owner's next settle. Changes that only remove people or make a key (`member-remove`, `member-leave`, `scope-rotate`, `owner-wrap`, `share-close`) never count toward the 4,096 changes an item keeps, so an owner can always remove someone; they are bounded by invitations, which count.

Limits in this release. Moving a file out of a shared folder takes it out of members' folder view but does not take back the file share; Share on the file does. Removing a member takes back every file in the folder, including one that was also shared with them on its own. A new key waits while a sharing key lookup fails for a passing reason, and so do additions. A new member opens files only after a device owning them settles. Each settle costs The AI Lab an audit service request per 200 items plus one file change per 7 people owed; each new key costs one X-Wing encapsulation per member on the owner's device and one change of up to about 410 KB.

## 20. Share links

A creator makes a link to one stored file (one version) for people without a TIP-ID: `https://vault.theailab.org/link#<link id>.<secret>`. The part after `#` never reaches a server, and the page takes it out of the address bar.

Keys. The link id is 16 random bytes and the secret 32. The link key is HKDF-SHA-256 of the secret, or, with a password, of the secret and the password stretched on the device (PBKDF2-SHA-256, 600,000 rounds, salted with the link id). The creator's device seals a package under the link key with AES-256-GCM, bound to the link id and the file id: the file key, the creator's TIP-ID and the file's name, type and size. With a password the audit service also keeps a check value, an HMAC of the stretched password under a key made from the secret, so it can refuse wrong guesses; without the secret a copy of the check value cannot be used to test passwords.

Terms (lib/links.js, signed by the creator's device as `tip-vault-link`): the file, an end date at most 30 days after the link is made (30 is the default) and a download limit from 1 to 1,000 (1,000 when none is set), plus the check value and the package. Only the person who stored the file makes links to it, while it is not in Trash or being deleted, their bill is not on hold and every place keeping it serves link holders. At most 20 open links a file and 500 a person. The creator revokes a link at any time, even with links switched off. The AI Lab can switch off one link (`POST /v1/coord/ops/links/{id}`) or every link of one person, now and later (`POST /v1/coord/ops/links-owner/{tip}`), with the operations token; the creator is told when a link is switched off.

Opening (`GET /v1/link/{id}`, `POST /v1/link/{id}/open`, no TIP-ID; 60 a minute from one visitor address and 120 a minute for one link). The audit service checks that links are on, that the link is not revoked, switched off, ended or used up, that the creator's bill is not on hold and that the file is kept and not in Trash; with a password it compares the check value (at most 10 wrong guesses an hour and 100 in all, after which the link locks). It then counts one download and returns the package, a session for this opening and a pass for each place that serves link holders (`tip-vault-link-pass`, signed by the audit service, for one file at one place, 2 minutes). A download that takes longer renews its passes with the session (`POST /v1/link/{id}/renew`, up to 6 hours, nothing counted); renewal stops as soon as the link is revoked, switched off or ends, so a link stops serving within 2 minutes. Places (0.7.0, feature `link-pass`) serve the header's core, the record, the segment table and the segments against the pass alone, only while the file is stored and not in Trash or being deleted: no history, owners or locks, so a link holder cannot learn who else holds the file. The page checks the header's core against the file id, that the receipt is the header owner's for this file and that the package names the same creator, decrypts the file in the browser, checks every segment against the receipt and the receipt against the creator's TIP-ID key, so it can say which verified TIP-ID shared the file. Saving again on the same page counts no new download.

Free storage. With `VAULT_FREE_LINK_BYTES` set, all links to the files one account pays for send out at most that many bytes in a UTC month, together, while the account is on free storage (allowance plan `closed-test`). An opening counts the size the file is billed at. The account's plan is read at each opening, so paid storage, a gift or a node's storage lifts the limit at once, and nothing is counted while it lasts. A file that no longer fits makes its links `paused`: `GET /v1/link/{id}` answers `state: "paused"` with `resumes_at` (the first of the next month, UTC), and an opening is refused with 429, the same two fields and no download counted against the link. Smaller files that still fit keep opening, and an opening already counted may finish. The account gets one `links_paused` notice a month, and `GET /v1/coord/allowance` carries `link_downloads: { limit_bytes, used_bytes, from, resets_at }` beside the signed statement. `VAULT_FREE_LINK_FROM` is the date it starts. Opening one's own files and files shared with a TIP-ID never count. A pass is a bearer pass for its 2 minutes, so a changed client can fetch the file more than once in one counted opening; places do not count bytes.

Switches: links need `VAULT_LINKS=on` and `VAULT_SHARING=on` at the audit service; switching either off stops every link at once. Behind the Cloudflare tunnel `VAULT_TRUST_CF_IP=on` makes limits use the visitor's address. Limits: a person who downloaded a file keeps it, and the file key it came with opens only that version. Downloads are counted per opening, before the bytes arrive. The browser holds the whole file in memory before saving it. Each opening costs The AI Lab an audit service request, a pass signature per place, one TIP-ID key lookup and the file's bytes leaving a place.

## 21. Share emails

When a file or folder is shared with someone, or someone is made an owner of a file, the audit service tells VP (`VAULT_NOTIFY_URL`, with a token VP keeps only the SHA-256 of): the person, the kind of notice, who did it and when. Never a file or folder name, which this service does not have. VP emails the person if their TIP-ID has a confirmed email address and they have not turned these emails off. VP sends at most one email for each sender every 6 hours and 10 a day to one person, and every email has a one-click unsubscribe. The audit service tries three times to reach VP, only over https (or on the same machine); VP sends each email once and does not retry a failed one, which then does not count toward the limits. The Inbox notice is the record. VP sends to the address on the TIP-ID without checking on the node whether the TIP-ID was since revoked. A file someone sends through the person's request link (section 22) is told too, once it waits for them (`upload_waiting`): the person, the kind and when it is deleted if they do not check it, with no sender (the sender has no TIP-ID) and never the request's title or what the sender typed. VP sends at most one such email every 6 hours to one person, inside the same 10 a day. Each email costs The AI Lab one VP request, one name lookup on the node and one sent email.

## 22. Request links

A person asks for files with a link, `https://vault.theailab.org/drop#<request id>`; people without a TIP-ID upload through it. The request's terms are signed by the person's device (`tip-vault-drop-request`): an end date at most 30 days away, a budget from 1 MB to 10 GB for everything the link takes, the largest file (at most 2 GB, what a browser can open and store again), at most 500 files, a short title the senders see, an optional folder and the person's sharing key (X-Wing: ML-KEM-768 + X25519). The upload page checks those terms against the person's TIP-ID key before it encrypts anything, and encrypts each file on the sender's device to that key alone: one lock, so only the person can open it. The sender's name or note, if they give one, travels inside the encrypted record and is not checked.

The audit service reserves each upload against the budget and the file count, and signs a pass (`tip-vault-drop-pass`, 3 hours) for one file at one place, chosen at random among places that take uploads, for at most the reserved size. A reservation keeps counting after its 3 hours until the audit service has asked its place: a finished upload then waits for the owner like any other, an unfinished one is deleted at the place and stops counting. Waiting and accepted uploads count toward the link for good; declined ones do not. The place (0.8.0, feature `drop-pass`) takes that one file against the pass, checks its id, owner, lock and sizes, its own space limit and, on an approved-only place, that the owner is approved, and keeps it in quarantine, sealed in its object store and readable only by its owner and the audit service, for 14 days. When the upload is finished the audit service checks that the place holds it and tells the person (`upload_waiting`). The person's device opens it with their sharing key, checking every segment, and on Accept stores it anew as an ordinary file of their own (sections 2 to 16, two copies, their own bill and allowance); the quarantined copy is then deleted. Decline deletes it. A deleted upload leaves a tombstone, so its pass cannot send it again. Uploads in quarantine never count toward the owner's uploads at a time, file count or allowance at the place. Nothing in quarantine is copied to a second place.

Limits: at most 50 open request links a person; 120 requests a minute from one visitor address and 240 for one link. Request links follow the share links switch (`VAULT_LINKS`) and sharing; The AI Lab's switch-off for one person's links covers them too. The person's bill pays for accepted files only; quarantined uploads count toward the link's budget. Each upload costs The AI Lab an audit request, a pass signature, a quarantine write at one place and, on Accept, the owner's own upload.

## 23. Comments

People who can open a file comment on it: the people a place serves it to right now (owners and people it is shared with, while it is not in Trash), and an editor of an owning organization only while their team lock stands and the organization's live roster still lists them as an editor. An organization's own TIP-ID is not a person: it takes no part and gets no notices. A comment is text of 1 to 4,000 characters, trimmed, with control characters other than line breaks taken out. One level of replies: a reply answers a live top-level comment on the same file, never another reply.

Keys. The comment key is HKDF-SHA-256 with the file key as input, the file id (UTF-8) as salt and `tip-vault comments v1` as info, 32 bytes. The body is the JSON `{"text": ...}`, sealed with AES-256-GCM under a random 12-byte IV, with the additional data `tip-vault comment v1|<object id>|<comment id>|<by>|<at>|<parent or empty>`. `ct` is the base64url of IV and ciphertext, at most 24 KiB. Anyone holding the file key reads and writes comments; the audit service and places hold no key and cannot.

Statements (lib/comments.js, signed by the author's device as `tip-vault-comment`, ML-DSA context `tip-vault-comment-v1`). Add is `{t, v: 1, op: "add", comment_id, object_id, by, at, parent, ct}`, with a comment id of 16 random bytes (22 base64url characters) and parent null or a comment id. Remove is `{t, v: 1, op: "remove", comment_id, object_id, by, at}`. Both are dated now and sent to the audit service under the device certificate that signed them.

Audit service. `POST /v1/coord/comments {statement}` checks the signature against the request's device key, that `by` is the signed-in TIP-ID and the date. An add needs comments switched on, a file that is kept and not in Trash or being deleted, an author who takes part (above), a live top-level parent on the same file if it is a reply, and an unused comment id. Roster checks are made first; the comment is then stored under the file's own lock, after checking again that the file is live, the author is on its history and the limits hold, so a comment is never kept for a file deleted at the same moment and a slow roster never holds the lock. The service keeps the statement and the device certificate, so readers can check who wrote it. A remove is the author's or an owner's (or an editor of an owning organization), and works with comments switched off; removing a top-level comment removes its replies too. A removed comment becomes a tombstone without its statement or certificate (the removal statement is kept, not shown). The answer is the comment's view.

Reading. `GET /v1/coord/comments/{object id}?limit=&before=&removed=` answers people who take part only (anyone else gets 404) with `{comments, more, before, limits}`: the newest `limit` live comments (200 by default, at most 1,000) before the cursor `before` (`<at>.<comment id>`, from the previous answer), oldest first. With `removed=1` the page also holds removed comments, as tombstones with `removed_at` and `removed_by`, so removed comments never crowd live ones out of a page unless asked for. The file's status (`GET /v1/coord/objects/{id}`) carries `comments`, the live count, for people who take part, and `POST /v1/coord/comments/counts {object_ids}` (up to 200) returns live counts for the files the person takes part in, so a page asks for comments only where there are some. The client checks each comment's device certificate against the author's TIP-ID key at the comment's `at` (the certificate is checked once per certificate and TIP-ID key in one reading, and the key is looked up for each comment's time, so a key change inside a certificate's window counts), the signature, that the statement's fields match the row, and decrypts it with the comment key. A comment that fails any check is shown as not verified, without text. The client opens the file key from the first place that answers, then the next.

Limits: 500 live comments a file (removed ones never count); at most 1,000 tombstones a file, the oldest dropped; 200 comments a person in one UTC day, counted apart from the comments so deleting a file does not give them back; 60 comment changes and 300 reads a minute for one person. Notices: each new comment tells the file's other people who take part with an Inbox notice (`kind: "comment"`, id `vault-comment:<object id>:<by>`), one per file and commenter, replaced by the newest; not someone who blocked the author. When a person's notices are trimmed (20 from one sender, 200 in all) comment notices go first, so they never push out a deletion or restore request. The audit service cannot tell whether a person a file was shared with has accepted it (that is their own lock, kept at the places), so they get notices before they accept. Comments send no email. When a file is deleted for good (by its owners, by its creator's tombstone, after Trash or by a billing order) its comments are deleted. At every start the audit service also deletes comments whose file is deleted for good or not kept, which covers files deleted while an earlier release ran after a rollback.

Trust. The audit service sees who commented on which file and when, whether it is a reply, and how long the sealed text is; never the text. It can withhold, reorder or hide comments, and clients cannot detect an omission; removal statements are not shown to clients, so a reader cannot check who removed a comment. A person removed from a file keeps the file key they had and can decrypt any later comment they obtain. The audit service refuses a comment not dated now, but readers check a comment at its own `at`, so a dishonest audit service holding a leaked device key could insert a backdated comment signed inside that key's certificate window and readers would accept it (see section 15). A comment that is not verified shows its author only as claimed, never as checked.

Switch: `VAULT_COMMENTS=on` at the audit service; off by default (also when the service is built in code, `allowComments`); health lists `comments`. Each comment costs The AI Lab an audit service request, a signature check, a stored row, a roster check for editors and a notice for each of the file's people; each reading costs a request and, on the reader's device, one TIP-ID key lookup per author certificate.

## 24. Deleting a whole vault

The owner deletes their vault with one signed request, may take it back until a day before the 30 days end, and gets a signed certificate when it is done. Nobody else can start it: neither the audit service nor The AI Lab can delete a vault its owner did not sign for (section 16's unpaid bill rule is separate).

Statement (`tip-vault-erase`, ML-DSA context `tip-vault-erase-v1`), signed by the owner's device: `{t, v: 1, op: "erase" | "keep", request_id, acct_pub, by, at}`, with 16 random bytes as request id (22 base64url characters). `erase` names the vault it is for by the `acct_pub` of its account record; `keep` leaves it out. `erase` needs a device certificate with the `erase` scope, a fresh fingerprint or face check (section 13a); `keep` does not. Both are dated within 5 minutes of now.

`POST /v1/coord/erase {statement}` and `GET /v1/coord/erase` (signed in as that person) answer `{state: "none" | "waiting" | "kept" | "done", request_id, at, until, keep_until, waiting_on, certificates}`. `until` is 30 days after `at`, and `keep_until` a day before that (`KEEP_CUTOFF_MS`), which leaves time to bring a large vault back. An `erase` that names another vault than a place has for this TIP-ID is refused. While waiting, `GET` also lists `to_trash: [{id, by_me}]`, up to 2,000 files the account pays for that are not in Trash yet, including one an editor added to its shared folder that the owner has not taken in. While a request waits, the audit service gives the account no upload tickets, takes no new share links or request links, and has ended the open ones (they stay ended if the owner keeps the vault). `keep` is refused from `keep_until` on. While the state is `kept`, its answer and `GET` list `to_restore: [{id, by_me}]`, up to 2,000 files a deletion put in Trash that can still come back, and `to_restore_total`. The owner's device restores them, and goes on at the next open if it was interrupted.

Files. The request deletes no file by itself. The owner's own device moves every file the account pays for to Trash (section 13a), and moves any it missed the next time the vault opens. Files the account added to someone else's shared folder belong to that folder's owner and stay. Each of these Trash changes is sent with `for_erase: <request_id>` beside `change`. The audit service refuses it (409) unless that request waits, so a second tab or device stops as soon as the vault is kept, and it marks the file, so `to_restore` never names a file the owner put in Trash for another reason. A file left out of Trash keeps the request open. Trash by the creator or the payer ends a co-owner's waiting deletion request on that file (place feature `trash-over-request`), and while the request waits only the account that pays may restore a file, so nobody else can hold a deletion up.

Finishing. On each daily pass from `until` on, the audit service works through these steps, and stops at the first that is not done, naming it in `waiting_on`:

1. `in_trash`, `not_in_trash`: files of the account not deleted yet.
2. `places_deleting`, `legal_hold`: files a place still has. Every configured place, and any other place listed for the file, is asked for each file until it answers that it has no such file. An unreachable place, or one no longer configured, counts as still having it. After three failures in a row a place is not asked again until the next pass.
3. `storage_backups_until`: 14 days after the last such answer (`STORAGE_BACKUP_DAYS`), or the longest backup lock of the places that were listed for the files or ever answered that they had one, for the recovery copies its storage keeps. This is a wait on the storage's configured expiry, which the operator must check; it is not an answer from the storage.
4. `places_not_ready`, `account_records`, `unlisted_files`: each place deletes the account record, `DELETE /v1/vault/account {request, cert, order}` (place 0.10.0, health feature `account-erase`; every configured place must have it). The place checks the owner's `erase` statement and its certificate at the statement's date, that it is at least 30 days old, the audit service's `tip-vault-account-erase` order for exactly that statement, and that it keeps no file the account pays for, whoever made it, and no upload waiting for the account (a refusal for that reason is `unlisted_files`: a file this service has no record of, which operations must look at). If its account record is another vault than the statement names, the named one is already gone there: the place changes nothing and answers `{ok: true, other_vault: true}`.
5. In one transaction, the audit service removes its records of the account (files, tickets, folders, links, request links, notices, settings, counters, and the words and name on comments it wrote elsewhere) and signs the certificate. Each file leaves its random id, marked deleted.

Certificate (`tip-vault-erasure-certificate`, context `tip-vault-erasure-certificate-v1`): `{t, v: 1, certificate_id, request_id, tip_id, requested_at, issued_at, files, files_sha256, places: [{place_id, files}], places_asked, last_confirmed_at, storage_backups_ended_at, account_records, account_backups_until, removed, kept}`. `account_backups_until` is when the places' storage drops its last recovery copy of the account record, which was deleted just before signing. `files_sha256` is the SHA-256 of the canonical list of file ids in order. `places` counts the files each place was listed for or answered that it had; `places_asked` lists every place that answered it has none of them. `kept` lists what stays: the places' deletion markers (section 12), key log entries (section 11, append-only), billing records (the usage ledger, standings from VP and its deletion orders, section 16), a block on public links set by operations, records of files and folders other people own that name this TIP-ID, and the request with its certificate. Not covered: copies other people saved or were given.

VP is told through the notice address of section 21, `{tip_id, kind, request_id}` with `vault_erase_started` (and `until`, `keep_until`), `vault_erase_kept` (and `until`, the last moment its files can come back from Trash) or `vault_erased` (and the certificate). It is told again on each pass until it answers, each message on its own. VP emails the owner, and at the end removes its copy of the recovery code and stops the storage subscription.

`GET /v1/coord/ops/erasures` (operations token) lists the open requests and what each waits for. A deletion marker also stops an old copy from coming back. After a certificate the person may set up a new vault under the same TIP-ID.

Limit. An `erase` statement has no end date, so a place would accept it again with a new order from the audit service, also after `keep`. It then deletes only the account record of the vault it names, never a file and never a later vault, and only while the place keeps no file the account pays for. The audit service signs one order per finished request, and forgets the statement and its certificate then and on `keep`.

Size. Files are read in pages. The last write, which removes the records of one account in one transaction, takes about 6 seconds for 100,000 files, and other requests wait meanwhile.

Cost. Each request costs The AI Lab one lookup at each place for each file, one account deletion at each place, up to three emails and one kept certificate.

## 25. Backups of the audit service's records

The files are kept by the places. The records about them (which file is where, folders, share links, comments, the billing ledger) are kept by the audit service alone, so it makes an encrypted backup of them, once a day by default. Off unless `VAULT_BACKUP_PUB` is set.

What is in one. A consistent copy of the database taken with SQLite's online copy, the files the service keeps beside it (`standing.json`, `usage.jsonl`, `usage-push.json`, `keys.json`) and its own key files, so one backup is enough to start again. File contents and file keys the service cannot read are not in it, because the service does not have them.

Format (`tvb`). `"TIPVAB1\n"`, the header length (u32, big endian), a `tipv1` header with one lock, then the encrypted segments. Inside is the statement length (u32), the statement and the database. The lock is X-Wing (ML-KEM-768 with X25519) to the restore key, whose private half is kept on no server. The statement is `{t: "tip-vault-audit-backup", v: 1, made_at, size, sha256, rows, usage_seq}`, signed with the audit service's ML-DSA-65 key under the context `tip-vault-audit-backup-v1`. A restore checks the encryption, the signature, the size, the digest, the database and the row counts, and keeps nothing when one of them fails.

Two processes. The audit service writes the encrypted file to a folder and holds no storage credential. `coordinator/backup-send.js` runs in its own container, sees that folder only, and holds a container SAS that allows `create` and nothing else. It refuses to start with any wider pass. It sends each file with one Put Blob that fails if the name is taken, compares the storage's MD5 with its own, and only then removes the file. At most three unsent backups are kept, for three days at most.

Expiry. The storage deletes backups on a fixed schedule, and a copy must be gone within the five weeks a deletion certificate names (section 24).

Health. `GET /v1/coord/health` shows `backup`: `off`, `ok`, or `late` when no backup has reached storage for one and a half periods and two hours.

After a restore the service first asks every place for the history of each file it keeps. A longer history that continues the restored one, with every signature checked, is taken over, before the service answers anyone. So a file moved to Trash, shared, unshared or deleted after the backup is in that state again. A place that does not answer is asked again on the next pass. Billing entries made after the backup come from VP's list (`scripts/audit-restore.js --vp-ledger`). Without them the service stops sending usage and says so in its log, because it would otherwise give used numbers to new entries.

Limits. What only the audit service held and that changed after the backup is lost: new folders, renames and moves, share and request links, comments, and requests to delete a vault. A file stored after the backup is still at its place and opens there, but the service does not know it, so it is in no list and is not audited. A history with a change the service cannot check, for example one by an editor who joined a shared folder after the backup, is not taken over. The log names the file, which stays stored and opens, but it cannot be changed until its records are put right. The key log has its own backups (section 25a).

## 25a. Backups of the key log

Witnesses and people remember the size and root of the newest checkpoint they saw (section 11). A restored log that lacks one published entry, or holds another entry in its place, is refused by all of them for good. So a daily copy is not enough here.

Rule. While backups are on, an entry is in the storage before any checkpoint covers it. The log signs and encrypts the entry, waits up to 10 seconds for the sender to confirm that storage holds the same bytes, and only then adds the entry, saves it on its own disk and asks the witnesses to cosign. When storage does not confirm, the log refuses the entry with 503 and changes nothing. It refuses further entries at once for 15 seconds and then tries again. Reading goes on. The vault page already retries a busy key log (`publishVaultKey`). Entries are added one at a time.

Files. The format, the restore key, the sender and the storage are those of section 25. The statement is `{t: "tip-vault-keylog-backup", v: 1, made_at, size, sha256, kind, entries, root}`, signed with the log's key under the context `tip-vault-keylog-backup-v1`. `entries` and `root` describe the tree with this backup applied. A full backup (`kind: "full"`, once a day, name `keylog-...`) holds every entry, the newest 20 checkpoints, the key rings and the log's key files. An entry backup (`kind: "entry"`, name `keylogadd-<number>-...`) holds one entry and the key rings.

An entry that was refused can still reach the storage. It was never published, and the entry that takes its number later carries a later `made_at`, which only goes up. A restore takes the latest one for each number.

Restore. `scripts/keylog-restore.js` takes the newest full backup and every entry after it, checks each signature and the root after each entry, and refuses a gap. It learns a rotated key from a backup signed by a key it already trusts. It skips files that do not check out and names them, because whoever holds the storage pass can add files. It marks the log as restored. A restored log answers 503 to everything but consistency proofs until every configured witness has cosigned its tree. A witness that saw more, or something else, refuses, and the log stays closed, also after a restart. So a restored log never signs a history that conflicts with the published one.

Start. The log does not start when its file cannot be read, or when it is missing although backups were made here before.

Rotation. The log makes a full backup with the new key and waits for the storage to confirm it before the new key signs anything. Without the confirmation the old key goes on and the rotation is tried at the next start.

Health. `GET /v1/dir/health` gives `ok` (false while it waits for its witnesses), `restoring` and `backup` (`off`, `ok`, or `late`, also after a refused entry).

Limits. The storage must be reachable to publish a new sharing key. An entry published before backups were switched on is covered from the first full backup. If a published entry is in no backup, this log cannot be continued, and people and witnesses would have to be moved to a new one by hand. The witnesses' own keys and state are not part of this.

## 15. Known limits (alpha)

- The browser vault page receives the TIP-ID identity secret key from the existing key helper to sign the device certificate, as a hex string that cannot be wiped. The spec's target is that the identity side (plugin or app) signs the certificate from the fixed template and the vault page never sees the identity key.
- The vault passkey's relying party is the VP host during the alpha, not a dedicated vault host.
- The master key is held as raw bytes in the page, not as a non-extractable WebCrypto key.
- After an owner or the creator changes their TIP-ID key, other people see older files as "not verified" until key history is served to the page.
- People a file is shared with, and its co-owners, can see the whole history of that file, including who else can open it.
- An editor's rights come from the organization's roster on the TIP network. Places and the audit service read it from a read replica and cache it for a minute, so a removal from the team takes up to a minute to end access.
- Changes need the audit service. While it is down, files still open from any place, and the creator can still delete directly, but nobody can share, add or remove owners, or approve a deletion.
- Removing someone stops access from then on. A copy they already saved cannot be taken back, and a removed owner keeps the file key they already had.
- A TIP-ID key that leaked before it was rotated out can still sign statements dated inside its own validity window for files stored before the rotation. The same holds for a leaked device key inside its certificate's 12 hours (review A, CR-A-4): places, the audit service and readers check every relayed statement at its own `at`, so a backdated receipt, change, own lock or tombstone verifies. Statements sent straight to a service must be dated now, and the key log takes a vault key entry only if it was made within 5 minutes; that does not cover statements relayed later. Planned fix: the audit service and places log the hash of every statement they accept in the key log (or a per-file witnessed head, see CR-B-7), and readers accept a relayed statement only with an inclusion proof dated within 5 minutes of its `at`, so a statement can never be dated before it was first seen.
- The post-quantum code is @noble/post-quantum 0.5.4, pinned. Known-answer tests (test/kat: X-Wing from draft-connolly-cfrg-xwing-kem-11, ML-DSA-65 key generation, signing and verification from NIST ACVP) run with the suite; moving to a newer release is a separate reviewed change.
- The key log's answer for one TIP-ID has no completeness proof, so a dishonest log could leave out a newer vault key when a sender looks it up; owners see their own entries at every unlock. Running at least two outside witnesses is recommended.
- The audit service orders every file's history alone (review B, CR-B-7). It could show different places different histories, or hold changes back from some of them. Clients compare heads across places and warn on a lag or a fork, but a client that reaches only one place cannot tell. Planned: the audit service logs every file's (object id, seq, head) in the key log, cosigned by the witnesses, and places and clients refuse a head that is not in a witnessed checkpoint, so one history is public and checkable.
- Retention after deletion (review B, CR-B-12). Places stop serving a deleted file at once and purge its segments, table, thumbnail, header, record and history a full delay (default 7 days) after they hear of it, unless a legal hold applies. Each place keeps the tombstone forever (object id, history position, time, creator's TIP-ID). The audit service keeps its own record of the file (creator, places, sealed seal keys, signed history, events) and the key log keeps vault key entries and library states, without time limit. A place's answer to an unsigned account lookup holds only the record's own fields (`v`, `tip_id`, `salt`, `wraps` with passkey ids, `kem_pub`, `kem_sk`, `epoch`, `acct_pub`, `sig`); a place refuses a record with any other field.
- The library is the union of what every place lists; signed library states with counters are logged but not yet enforced by the page.
- Usage is counted only for files registered with the audit service. A file stored at a place and never registered is neither copied nor billed; places do not yet report such files.
- The safety cap for paid accounts (`VAULT_PAID_SAFETY_CAP_BYTES`, 1 TiB until the founder sets it) and the closed-test default are configuration, not published numbers.
