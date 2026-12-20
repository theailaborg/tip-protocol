# Organization identifiers

How an organization's identity is anchored on TIP, how an organization that has
no registry number yet can still register, and how its real number is attached
later. For implementers of verification providers (VPs) and clients.

## What an organization's identity rests on

Every identity carries a dedup hash, `Poseidon(identifier, date, country)`, proven
in zero knowledge at registration. The node refuses a second identity with the
same hash, so one organization maps to one TIP-ID.

For an organization the identifier is normally its **registry number**: the one
number its country's company registry issues (UK Companies House number, Indian
CIN, US federal EIN, and so on; the accepted schemes per country are in
`shared/org-id-schemes.js`), with its date of incorporation. A number an
organization can hold several of is never accepted (GSTIN, VAT): each would mint
a separate identity. India's PAN is the one exception, under the rules below.

The TIP-ID itself comes from the organization's keypair, not from the number, so
it never changes when the identifier behind it does.

### India

Every Indian organization holds exactly one PAN for life, and its 4th letter
names the holder type, so the PAN decides which number is the identity:

| PAN 4th letter | Organization | Identity | Also checked |
|---|---|---|---|
| C | company | CIN (required) | PAN |
| F | LLP | PAN | LLPIN (required) |
| F | partnership firm | PAN (`--partnership-firm`) | |
| A, B, G, J, L, T | association, body of individuals, government body, juridical person, local authority, trust | PAN | |

- The PAN is required for every Indian organization (`register-org.js --pan`).
  A person's PAN (P) and a Hindu undivided family's (H) are refused.
- A firm and an LLP both carry F, and both are kept under the PAN, so one can
  never be registered again as the other. An LLP also passes its LLPIN, which is
  checked too; a partnership firm passes `--partnership-firm`, after the GST
  portal shows its constitution as "Partnership".
- A GSTIN is refused: a business holds one per state, and a GSTIN can be
  re-issued. It carries the PAN (characters 3 to 12), which is used instead.
- Before registering, the script asks the node (`GET
  /v1/identity/by-dedup-hash/:hash`) whether the hash of **every** number given
  already backs an identity, and stops if one does. The node itself refuses only
  a repeat of the hash it is sent, and cannot link a company's PAN to its CIN.
- Organizations registered before these rules used their CIN or LLPIN. A
  company's CIN is still its identity; an LLP's LLPIN is now checked beside its
  PAN, so an LLP registered before cannot come back under its PAN.

## Organizations without a registry number

A newly formed organization (a new chapter or unit of an established body, a
company not yet filed) has no registry number to hash. It registers with a
**Lab-issued org ID** instead, and the chain says so: the identity carries
`org_id_basis: "lab_issued"`.

| `org_id_basis` | Meaning |
|---|---|
| `registry` | The dedup hash rests on a government registry number. Every organization registered before this field existed reads as `registry`. |
| `lab_issued` | The dedup hash rests on a Lab-issued org ID; the organization has no registry number yet. Clients show "Lab-issued ID, not yet registry-verified". |
| `null` | Persons, and unknown identities. |

The VP that registers the organization issues the ID and keeps the only durable
record of it in its ledger. That record matters: the organization's key recovery
proves the original dedup hash, which needs the Lab ID.

### Lab-issued org ID format

```text
TIPORG-<CC>-<R>-<KK>          e.g. TIPORG-US-3MKXNR63CBQX-64
```

- `CC`: the organization's ISO 3166-1 alpha-2 country.
- `R`: 12 characters from the Crockford alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`
  (no I, L, O, U), each drawn with a CSPRNG (60 bits).
- `KK`: check digits. Build a digit string `D`: each letter of `CC` as the two
  digits `ord(c) - 55` (A = 10 … Z = 35), then each character of `R` as its
  two-digit index in the alphabet (00 … 31). `KK = 98 - (D + "00") mod 97`,
  zero-padded to two digits.
- What is hashed is the canonical form: uppercase, every non-alphanumeric removed
  (`TIPORGUS3MKXNR63CBQX64`).
- Valid when the canonical form matches `^TIPORG([A-Z]{2})([0-9A-HJKMNP-TV-Z]{12})(\d{2})$`,
  `CC` is the organization's country, and `(D + KK) mod 97 == 1`. Look-alikes are
  refused, never folded (O is not 0, I and L are not 1).

Encoding every character as exactly two digits means the check digits catch every
single-character substitution and every swap of neighbouring characters. The
prefix guarantees no Lab-issued ID can equal a registry number of any country.

Fixed vectors every implementation must accept:

```text
TIPORG-US-3MKXNR63CBQX-64
TIPORG-GB-0000000000Z0-27
TIPORG-IN-ZZZZZZZZZZZZ-90
```

Reference implementation: `generateLabOrgId` / `parseLabOrgId` in
`shared/org-id-schemes.js`.

### Registration

`REGISTER_IDENTITY` gains one optional signed field, `org_id_basis`, accepted only
as `"lab_issued"` and only on organizations. It is stripped when absent, so the
signed bytes of every other registration are unchanged
([SIGNING_VERSIONING.md](./SIGNING_VERSIONING.md)). The founding date stands in
for the incorporation date in the dedup hash.

`scripts/register-org.js --lab-issued --vp-url <VP>` does the whole
flow in one run, signed with the approving VP's key:

1. generates the Lab ID;
2. **reserves** it in the VP's ledger; if the VP is unreachable or refuses, the
   run stops before anything reaches the chain, so every Lab ID on chain is in a
   ledger;
3. registers the organization (`org_id_basis: "lab_issued"`);
4. waits until the identity has **committed**, then **confirms** the TIP-ID to the
   VP, so a confirmed row always points at an identity that exists;
5. hands the key file, locked with 12 recovery words, and the words to the VP
   (`POST /api/recovery/handover`, `scripts/vp-recovery-handover.js`), prints the
   handover link for the organization's registered approver, and deletes the local
   key file. The file never carries the founding date. `--no-handover` keeps the
   file and prints the words once instead; every registration, Lab-issued or not,
   takes the same handover step.

An organization that also runs a node keeps its file until the node is
registered, because the node registration is cosigned with the organization's
key: run `register-org.js` with `--no-handover`, then `register-node.js` with
the same `--partner` and `--operated-by`, `--operator-key-file` and
`--operator-key-phrase`, fill the
node's `node.env`, then `scripts/org-key-handover.js --key-file <file> --phrase
"<12 words>" --node-dir generated/<partner>/node --vp-url <VP> --vp-file <VP key>
--node-url <node>`. That script puts everything on one handover link: the
organization key file and its words, and the node key, `node.env` and the
partner README. It never sends a genesis: a partner's clone carries mainnet's,
and a test-network partner gets the test `genesis.json` with the setup
commands. It sends only after checking
that the words open the file, that the chain shows the organization active with
the same public key, that the node is registered and operated by that
organization, and that `node.env` carries its classifier key and metrics token.
It prints the link for the key holder and deletes the local organization key
file. An organization that runs no node passes `--org-only` (or simply registers
without `--no-handover`).

`scripts/lab-org-id.js` checks an ID (`--check`), re-sends a lost confirmation
after checking the chain (`--confirm`, from the key file or from `--lab-id`,
`--tip-id` and `--dedup-hash` once the file has been handed over), and voids a reservation whose
registration never reached the chain (`--void`; see below).

### The VP ledger API

Three calls from the registration machine to the VP. Each body is signed with the
approving VP's key using the standard body recipe: ML-DSA-65 over the ASCII hex of
SHAKE-256 of the canonical JSON (sorted keys, no whitespace) of the body without
`signature`. The VP verifies against its own public key and refuses a
`requested_at` (epoch ms) more than 5 minutes from its clock.

| Call | Body |
|---|---|
| `POST /api/lab-org-ids` (reserve) | `{ lab_id, org_name, region, founded_on, vp_id, node_url, requested_at, signature }` |
| `POST /api/lab-org-ids/{lab_id}/registered` (confirm) | `{ lab_id, tip_id, dedup_hash, vp_id, requested_at, signature }` |
| `POST /api/lab-org-ids/{lab_id}/void` (void) | `{ lab_id, founded_on, vp_id, requested_at, signature }` |

Rules a VP applies:

- One active Lab ID per organization (name and country): a second reservation is
  `409 org_has_lab_id`; a reused `lab_id` with other details is `409 lab_id_taken`;
  reserving a voided `lab_id` is `409 lab_id_voided`. Identical repeats are
  idempotent.
- A confirm is recorded even on a voided row (the chain wins over a void: a confirm
  only follows a committed registration, and key recovery needs the row).
- A void is refused for a registered row (`409 lab_id_registered`), for a
  reservation younger than 10 minutes (`409 reservation_too_recent`; a
  registration whose request timed out can still be committing), and when
  `founded_on` differs from the reservation (`409 founded_on_mismatch`).
  `lab-org-id.js --void` also requires a ready, unhalted node to report the Lab
  ID's dedup hash as unregistered twice, a minute apart.
- Rows are never deleted.

Reference client: `scripts/vp-lab-ledger.js`; its test pins the three bodies.

## Attaching the registry number later

When a `lab_issued` organization receives its registry number, `ORG_REGISTRY_ATTACHED`
adds the new dedup hash to the **same** TIP-ID and sets `org_id_basis` to
`registry`. Nothing else about the identity changes: TIP-ID, keys, operated nodes
and signed content stay as they are, and the Lab-issued hash stays reserved.

Signed canonical body (both signatures over the same bytes):

```text
{ dedup_hash, tip_id, vp_id, zk_proof }
```

- Signed by the VP that registered the organization (it holds the Lab ID record),
  and cosigned by the organization (`tx.data.cosignatures`, signer kind `subject`).
- Refused before activation, for an organization that is not `lab_issued`, for
  another VP, for a dedup hash any identity already holds (also within one batch,
  across both transaction types), and for a second attach.
- `POST /v1/identity/:tipId/registry` with
  `{ tip_id, dedup_hash, zk_proof, vp_id, vp_signature, org_signature }`.
  Reference client: `scripts/attach-org-registry.js`.

## Key recovery

Org key recovery proves a dedup hash of the identity. A `lab_issued` organization
proves the original hash, which needs the Lab ID and founding date from the VP's
ledger. After an attach either hash works: send the optional, unsigned
`dedup_hash` on `POST /v1/identity/:tipId/keys/recover` to name the one the proof
is for (omit it for the original). A hash owned by another identity is
`403 dedup_hash_not_owned`; a non-canonical value is `400 dedup_hash_invalid`.

## Canonical dedup hashes

A dedup hash is a decimal BN254 field element. From the same activation it must be
canonical: no leading zero, below the field order. The proof verifier parses
`"0123"` as 123, so a padded copy of a registered hash would otherwise pass its
proof and miss the exact-match dedup check.

## Activation

All of the above is one commit-rule change, gated on `LAB_ISSUED_ORGS.ACTIVATION_MS`
(isolated test networks override it with `TIP_LAB_ISSUED_ORGS_ACTIVATION_MS`).
Before it, nodes refuse `org_id_basis` (`409 org_id_basis_not_open`) and
`ORG_REGISTRY_ATTACHED` (`409 org_registry_attach_not_open`). Every node must run
the release before the activation time.
