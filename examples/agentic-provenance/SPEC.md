# Agent records: specification

The signed records used by `examples/agentic-provenance`, written down so a
second implementation (the JS node, an SDK, another language) produces
byte-identical records. The golden vectors in
[`vectors/agent-records-v1.json`](vectors/agent-records-v1.json) freeze the
signed bytes, and two independent implementations check them:

```bash
python -m pytest -q test_vectors.py                  # this Python code
node examples/agentic-provenance/verify_vectors.js   # TIP's shared/crypto.js and shared/merkle.js
```

These records are not TIP transactions. They do not change the DAG, the
consensus rules or any node. Making any of them a transaction type would go
through TIP's RFC process (`docs/RFC_PROCESS.md`).

## 1. Envelope

Every record is a JSON object with two members:

```json
{ "body": { ... }, "sig": "<hex>" }
```

- `body` always has `schema` = `"tip-agentic-provenance/v1"`, a `type`, and
  the algorithm labels `sig_alg` = `"ML-DSA-65"` and `hash_alg` =
  `"SHAKE-256"`. The labels sit inside the signed body, so they cannot be
  swapped or stripped without breaking the signature.
- `sig` is the hex ML-DSA-65 (FIPS 204) signature over the digest below, made
  with the key named in the body (`issuer_key`, `agent_key` or `site_key`).

## 2. Signed bytes

1. **Canonical JSON** of `body`, the same function as `canonicalJson()` in
   `shared/crypto.js`:
   - object keys sorted by UTF-16 code units (so `"\u{1F600}"` sorts before
     `"ﬀ"`), no whitespace;
   - strings written as JSON with non-ASCII kept as UTF-8, and control
     characters escaped the way `JSON.stringify` escapes them;
   - only strings, integers within ±(2^53 − 1), booleans, null, arrays and
     objects. Floats are refused, because languages print some of them
     differently.
2. **Digest** = SHAKE-256 of the canonical JSON's UTF-8 bytes, 32 bytes,
   written as 64 lowercase hex characters.
3. **Signature** = ML-DSA-65 over the digest's ASCII bytes (the 64 hex
   characters), exactly as TIP's `signBody` convention.
4. **Record id** = the digest. Records refer to each other by record id.

A verifier accepts only listed algorithm labels; any other label, a missing
label or a downgrade is refused.

## 3. Record types

Times are integer milliseconds since the Unix epoch. `tip://id/...` values are
TIP-IDs; `tip-agent:<16 hex>` is an illustrative agent identifier
(SHAKE-256 of the agent's public key), not a TIP URI namespace.

### delegation (a Mandate)

Signed by the principal (`issuer_key`). Authorizes one agent key.

| Field | Meaning |
|---|---|
| `issuer`, `issuer_key` | the principal's TIP-ID and the key it signs with |
| `subject`, `subject_key` | the agent's identifier and public key |
| `scope` | `{actions: [...], resources: [prefix, ...]}` |
| `not_before`, `expires_at`, `issued_at` | validity window and issue time |
| `parent` | record id of the parent Mandate, or `null` for a root Mandate |
| `nonce` | 16 random bytes, hex |
| optional `exposure` | `{id, purpose, max_subjects}`: a shared cap on distinct people for all agents of the principal under this purpose |
| optional `budget`, `approval_required`, `purpose` | a shared spend limit, actions that also need a signed human approval, and the purpose every request must name |

A sub-Mandate can only narrow its parent: scope, limits, purpose and the
approval list.

### action (an agent's request)

Signed by the agent (`agent_key`). Commits to one exact action.

| Field | Meaning |
|---|---|
| `agent`, `agent_key` | the agent's identifier and public key |
| `chain` | record ids of the Mandates, root first |
| `action`, `resource` | what the agent asks to do, and where |
| `content_hash`, `base_hash` | SHAKE-256 of the new content and of the version it replaces, or `null` |
| `nonce`, `issued_at` | replay protection and time |
| optional `purpose`, `audience`, `spend`, `inputs`, `ingredients`, ... | see `make_request` in `tip_agentic.py` |

### receipt

Signed by the site (`site_key`). Written for every attempt, allowed or refused.

| Field | Meaning |
|---|---|
| `site`, `site_key` | the site's TIP-ID and key |
| `request` | record id of the request |
| `agent`, `chain`, `action` | copied from the request |
| `resource_ref` | for personal records, a peppered reference in place of the record path |
| `decision`, `reason` | `"committed"` or `"rejected"`, and why |
| `before_hash`, `after_hash` | SHAKE-256 of the resource before and after |
| `decided_at`, `log_index` | time and position in the site's log |
| optional `exposure`, `budget` | the shared limit's state before and after |
| optional `warning` | set when a shared limit reaches the site's warning share |

The agent itself is told only the decision and the receipt id; the counts
stay in the receipt with the site.

### checkpoint

Signed by the site. Commits to the whole log after a receipt.

| Field | Meaning |
|---|---|
| `site`, `site_key` | as above |
| `size` | number of receipts in the log |
| `root` | Merkle root of the receipt ids |
| `at` | time |

The log is the same construction as `shared/merkle.js`:
leaf = SHAKE-256(`"L"` + receipt id), node = SHAKE-256(`"N"` + left + right).
An inclusion proof is a list of `{hash, position}` steps.

### stop_all and resume

Signed by the principal (`issuer_key`): `issuer`, `issuer_key`,
`declared_at`, `nonce`. A Stop All halts every agent of the principal at every
site from `max(declared_at, first publication)`; only the principal's own
signed resume lifts it. Neither can be back-dated.

### revocation

Signed by the principal: `issuer`, `issuer_key`, `target` (the record id of a
Mandate) and `revoked_at`.

## 4. What the vectors contain

| Section | What it fixes |
|---|---|
| `public_keys` | three test keys made from fixed seeds (never real keys) |
| `canonical_cases` | five inputs where JSON writers differ: key order by UTF-16, escapes, non-ASCII text, safe-integer edges, nesting |
| `records` | one record of each type with its canonical JSON, digest and record id |
| `merkle` | receipt inclusion proofs against their checkpoints, including a refused receipt |
| `negative` | records that must fail: one changed character, a swapped algorithm label, a signature from another key |

ML-DSA-65 signing is hedged, so regenerating the file gives new signatures
and nonces. The committed file is the reference. Regenerate it only when a
record format changes on purpose (`python make_vectors.py vectors/agent-records-v1.json`).
