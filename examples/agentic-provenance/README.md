# Agentic provenance on TIP primitives

> **Nothing here is live on the TIP network.** This is an example that runs on
> one machine with synthetic data and in-memory TIP nodes started by its own
> tests. Stop notices, approvals, live status, agent records and seals are
> simulated here to show how Section 23.2 could work; none of it describes
> what TIP runs today.

A small, runnable reference for one question TIP's content provenance does not
answer on its own: when an AI agent acts on someone else's system, **which agent
acted, on whose authority, and what exactly did it do?**

The demo answers all three with signed records that anyone can check using
public keys. It reuses TIP's existing primitives and conventions. It does not
change the DAG, the transaction format, trust scoring or consensus, so it sits
outside the RFC process. A protocol-level version would go through an RFC.

## Start here

| If you want to... | Run or read |
|---|---|
| See how far this implements TIP for AI Agents 1.11 and 1.12, item by item | `python3 interim_conformance.py`, then [`INTERIM_PROFILE.md`](INTERIM_PROFILE.md) |
| Run everything | `npm install` at the repository root, then `python -m pytest -q` here (518 tests; 35 start a TIP node from this repository) |
| Check the records with TIP's own JavaScript | `node verify_vectors.js` and `node verify_interim_vectors.js` |
| Read the record format | [`SPEC.md`](SPEC.md) |
| See how it maps to OWASP, IETF and regulation | [`STANDARDS.md`](STANDARDS.md) |
| See it in a browser | the replay at https://tip-research-explorer.vercel.app/proof |

Nothing here changes the node, the DAG, the transaction format or consensus.
Everything on TIP goes through endpoints a node already serves.

## In plain words

1. A company with a TIP-ID gives its AI agent a signed permission slip: this
   agent key may edit these pages until this time.
2. The agent can hand part of that job to a helper agent, but only a smaller
   part. It can never pass on more than it was given.
3. Before acting, the agent signs exactly what it will do, including a hash of
   the exact content it will write.
4. The website checks all of this before anything changes. Whatever it decides,
   it signs a receipt and adds it to a tamper-evident log.
5. Later, anyone can take the records and check them with public keys alone,
   without trusting the agent, the company or the website.

## What you will see

`python demo.py` prints the three answers for a real edit, then tries seven
attacks and mistakes. Typical output (ids differ on every run):

```
Independent check: VALID
  Which agent acted?       tip-agent:b807103363436ee5
  On whose authority?      tip://id/IN-e7ee3f3195ef6f4a via tip://id/IN-e7ee3f3195ef6f4a -> tip-agent:cca2ac49bd54beff
  What did it do?          edit https://site.example/docs/pricing/plan.txt committed

Attacks and mistakes (each refusal is itself a signed, logged receipt):
  Other company signs authority in org's name    rejected  root delegation not signed by the key registered for tip://id/IN-...
  Stolen chain used with a different key         rejected  acting key is not the key the chain delegates to
  Sub-agent tries delete (not granted)           rejected  'delete' on https://site.example/docs/pricing/plan.txt is outside the delegated scope
  Agent grants sub-agent more than it holds      rejected  sub-delegation ... is wider than its parent
  Signed '+200', delivered '-200'                rejected  delivered content does not match what the agent signed
  Same request sent twice                        rejected  replayed request
  Principal revoked the agent                    rejected  delegation ... revoked at 1800000060000

Earlier edit re-checked after the revocation: VALID (authority is judged at the time of the action)
Same record with the receipt edited afterwards: INVALID
```

`node verify_with_tip.js` on the exported valid record, using TIP's own
`shared/crypto.js` and `shared/merkle.js` (Node 24, @noble/post-quantum 0.5.4):

```
PASS  every record labeled ML-DSA-65 + SHAKE-256 (inside the signed body)
PASS  agent request signed by the agent key
PASS  delegation 1f9a31a1e6bc signed by its issuer
PASS  delegation e0a148bf3b5a signed by its issuer
PASS  request chain ids match the delegations
PASS  receipt signed by the site key
PASS  receipt points at this request
PASS  checkpoint signed by the site key
PASS  receipt included in the checkpointed log (shared/merkle.js)

CNA-2 hashContent("balance=+100") = 1766c1a2a9bfa3
CNA-2 hashContent("balance=-100") = 1766c1a2a9bfa3  (same)

9/9 checks passed
```

## The flow

```
 Principal (TIP-ID)                    Agent                         Site (TIP-ID)
 ──────────────────                    ─────                         ─────────────
 signs a delegation  ───────────────▶  may sub-delegate a
 (agent key, scope,                    narrower scope
  validity window)                          │
                                            ▼
                                       signs a request:            checks, in order:
                                       action, resource,   ─────▶  signature, freshness,
                                       exact content hash,         replay, chain to the
                                       base hash, nonce            principal's registered
                                                                   key, scope, revocation,
                                                                   delivered bytes, base
                                                                            │
                                                                            ▼
                                                                   signs a receipt for every
                                                                   decision (commit or refusal),
                                                                   appends it to a Merkle log,
                                                                   signs a log checkpoint
                                                                            │
 Anyone ◀───────────────── evidence bundle (request, chain, receipt, proof, checkpoint)
 re-derives authority from the signed chain and checks the receipt is in the log.
```

| Question | Answered by |
|---|---|
| Which agent acted? | The request is signed by the agent's ML-DSA-65 key, and the chain's last link names that exact key. |
| On whose authority? | Each delegation is signed by the key above it, ending at a TIP-ID whose registered key must match. Sub-delegations can only narrow scope and time. |
| What did it do? | The agent signs the exact content hash before acting. The site signs a receipt with before and after hashes, logged under a signed Merkle checkpoint. |

## What it reuses from TIP

| TIP convention | Where in this repo | Used here for |
|---|---|---|
| ML-DSA-65 (FIPS 204), 1952-byte keys, 3309-byte signatures | `shared/crypto.js` | every signature |
| SHAKE-256 | `shared/crypto.js` | ids, content hashes, log |
| `canonicalJson` (sorted keys, compact) and `signBody` (sign the SHAKE-256 of the canonical JSON) | `shared/crypto.js` | record ids and signatures |
| TIP-ID derivation `tip://id/<REGION>-<hash16>` | `generateTIPID` | principals and the site |
| Merkle construction (`L`/`N` prefixes, odd node promoted) | `shared/merkle.js` | the receipt log |

`verify_with_tip.js` checks the Python-produced records with TIP's own Node
functions, so the two implementations can be compared directly.

## Interactive simulation and saved evidence

The [reviewer guide](SIMULATION.md) adds 15 editable cases across healthcare,
finance, government, education and privacy, seeded workloads, local SQLite
history, signed evidence and deterministic policy replay. Start the local UI:

```bash
python -m pip install -r examples/agentic-provenance/requirements.txt
cd examples/agentic-provenance
python simulation_server.py
```

Open `http://127.0.0.1:8766/`. Each run is a separate synthetic experiment.
The public [research explorer](https://tip-research-explorer.vercel.app/) is a
separate explanatory application; this PR does not deploy this local database
or reviewer to Vercel. The [conformance checklist](CONFORMANCE.md) maps the
underlying reference gateway to runnable checks and records its limits.

The gateway work below and the policy simulator are complementary layers.
The simulator reuses TIP signing and Merkle primitives; it does not turn its
scenario labels into registered organizations or execute real-world effects.

A small, runnable reference for one question TIP's content provenance does not
answer on its own: when an AI agent acts on someone else's system, **which agent
acted, on whose authority, and what exactly did it do?**

The demo answers all three with signed records that anyone can check using
public keys. It reuses TIP's existing primitives and conventions. It does not
change the DAG, the transaction format, trust scoring or consensus, so it sits
outside the RFC process. A protocol-level version would go through an RFC.

## Reading TIP-IDs from a TIP node

`tip_node.py` gives the gateway a directory backed by running TIP nodes. It
reads endpoints the nodes already serve, and writes nothing to them:

| Endpoint | Used for |
|---|---|
| `GET /v1/identity/{tipId}` | who the principal is, and its status |
| `GET /v1/identity/{tipId}/keys` | every key it has held, with `valid_from_ts` and `valid_to_ts` |
| `GET /v1/revocations` | revoked TIP-IDs and when |

- **Two operators.** Given nodes from two or more operators, every read needs
  answers from at least two of them. Where they differ, the stricter answer
  wins: a key counts only while every node holds it in effect, and a TIP-ID is
  revoked from the earliest time any node lists.
- **One operator says so.** With one operator configured, every read trusts
  that operator's nodes alone. `last_sync_result` then has `single_operator:
  true` and a warning, and every Receipt carries `registry_check` with the
  number of operators read, `single_operator` and the same warning, so nobody
  mistakes a one-node check for a two-operator check.
- **Start time.** A key counts only from its start time. A rotation can be
  recorded up to a day before it starts, and the node lists the new key as
  active from the moment it is recorded; until the start time the old key is
  still the key.
- **Key change.** A root Mandate must be signed by a key in effect both when it
  was issued and when the agent acts. After a key change, Mandates signed with
  the old key stop authorizing new actions and cannot be back-dated past the
  change; actions taken before it still verify at their own time.
- **Revocation.** A revoked principal TIP-ID stops its agents from the
  revocation time.
- **Node unreachable.** If the nodes cannot be read, or answer inconsistently,
  the gateway refuses everything except the site's declared safe-state actions
  (`safe_state_actions`, as action and resource prefix). Those run on the last
  good copy and their Receipts are marked `degraded`. A safe-state action can
  never touch a person's record or spend a shared limit.
- **What the agent is told.** `agent_reply` gives the agent only the decision
  and a receipt id. A full shared limit answers 429 in the envelope of the
  node's organization email pool answer (`email_sign_pool_limit`, node
  2.9.10), but with no `used`, no `limit` and no pool id, and the same answer
  whichever limit refused, because any of those can show whether a patient was
  already counted. An unreachable limit service answers 503. The signed
  Receipt, with its counts, stays with the site and its auditors.

`local_tip_node.js` starts the node's own HTTP API, DAG and commit handler on
this machine, in memory, for `test_tip_node.py`; some tests start two, one per
operator. Consensus is replaced by a queue the test commits. `record_trace.py`
writes the scenario as a replayable trace; the
[live proof](https://tip-research-explorer.vercel.app/proof) re-checks every
signature in it in the browser.

```bash
npm install                       # at the repository root, once
cd examples/agentic-provenance
python -m pytest -q test_tip_node.py
```

## The interim profile of TIP for AI Agents 1.11 and 1.12

[`INTERIM_PROFILE.md`](INTERIM_PROFILE.md) goes through Section 23.2 of TIP
for AI Agents (the interim profile The AI Lab deploys now) item by item: the
17 items of Version 1.11, the changes Version 1.12 makes to items 6, 16 and
Section 9.1, and its new item 18 (approval devices). All 18 items are
implemented and tested; a site opts in with
`SiteGateway(..., profile="interim")`, and the default behavior of the
example is unchanged. The sections below describe each part.

## The interim profile, checked in one command

    python3 interim_conformance.py

runs the tests behind each item of Section 23.2 of TIP for AI Agents 1.12 and
prints each item beside what just passed.
An item whose tests fail is reported FAIL and the command exits non-zero.
[`INTERIM_PROFILE.md`](INTERIM_PROFILE.md) says, for each item, what is done
and what is not.

## Receipt log and TIP Seals (Section 12.2)

Section 12.2 of TIP for AI Agents 1.11 asks for a receipt log with the tree
shape and proofs of RFC 9162, hashed with SHAKE-256, and notes that TIP's
`shared/merkle.js` builds a different tree without consistency proofs.
[`rfc9162.py`](rfc9162.py) is that log: appends keep only the right edge of
complete subtrees, it serves inclusion and consistency proofs for any size,
and it signs `tip-seal/1` seals (`log_id`, `size`, `root`, `sealed_at`,
`receipt_key_id`, `prev`). `test_rfc9162.py` matches the RFC 6962 reference
roots and proofs with SHA-256, checks every proof for logs up to 70 leaves
with SHAKE-256, refuses a forked log and a broken seal chain, and has
[`rfc9162.js`](rfc9162.js), written separately on `@noble/hashes`, verify the
same proofs. `shared/merkle.js` and the node's state tree are not touched.

## Stop notices and the emergency stop (Section 23.2, items 7 and 17)

[`stop_notice.py`](stop_notice.py) gives a site a `stop_uri` desk that takes
`tip-stop/1` notices as `application/tip-stop+json`, checks the salted
audience, the signer's key in effect, the time window and the nonce, keeps a
stop list that the gateway reads inside check 12 (later requests are refused
with `stopped`), and answers with a `tip-stop-ack/1` signed by its receipt key
and appended to its RFC 9162 receipt log. The client side repeats each send
once a minute until a valid acknowledgment arrives and shows which sites have
acknowledged. `emergency_stop()` is one notice with target `all`; it is not
TIP Stop All and is never called that. `test_stop_notice.py` covers refusals,
the cutoff, who may stop what, a forged acknowledgment, a site that is down
and comes back, and the agent signer's refusal.

## On a running TIP node, with no ledger change (items 8, 9, 10, 16, 17)

[`seal_anchor.py`](seal_anchor.py) and
[`interim_records.py`](interim_records.py) put the interim profile's records
on TIP the way Section 23.2 says, as ordinary content records sent to the
node's public `POST /v1/content/register` and read back from
`GET /v1/content/:ctid`: seal digests (item 10, daily), the approval before
an irreversible action is allowed to run (item 16 and Section 12.13, with
`anchor_ctid` and `anchor_ledger_time` in the receipt), the emergency stop
notice (item 17), interim agent records and site key records (items 8 and 9,
each signed twice and withdrawn through the node's public retract endpoint).
For item 16 the site also reads status from the nodes at the moment of action
and writes `status_seen` into the receipt. The tests run against
`local_tip_node.js`, the node's own API, DAG and commit handler in memory.

## Live status, TIP Approval, approval devices and agent runs (items 13, 16, 18, 14)

[`live_status.py`](live_status.py) is the issuer's responder and the site's
check of `tip-live/1` statements: any write needs a fresh active statement,
and a stopped or forked one ends the mandate. [`tip_approval.py`](tip_approval.py)
is TIP Approval: a challenge signed by the site, a user-verified WebAuthn
assertion from a second device, the approval registered on TIP as its one
signature before the site acts, used once. The site asks for an approval
only after every other check has passed, and limits how many challenges an
issuer can open (Section 9.1 in 1.12).
[`interim_devices.py`](interim_devices.py) is item 18: the second device
counts only through a `tip-interim-device/1` record that the owner's TIP-ID
registered on TIP. A first device is endorsed by the Verification Provider in
a verified session, every later one by a device already usable; each waits 24
hours before it approves or endorses, a synced (backup-eligible) credential
never counts, a retracted record never counts again, and the approval carries
the device chain back to the first device, refused with `device_not_usable`
otherwise. [`run_profile.py`](run_profile.py)
is the run profile: launchers, admissions, `run_ref`, generations, run stops
and a sealed run log. `test_emergency_stop.py` runs item 17 end to end on a
node: a fresh biometric, the stop to a known site and to the responder (which
stops a site the client never knew), registration on TIP, and a key change.

## TIP at the MCP boundary

[`mcp_adapter.py`](mcp_adapter.py) makes an MCP server a TIP receiving
site, as the standard's MCP mapping says. Every `tools/call` carries the
agent's signed Action Request and mandates in `_meta` and gets a
site-signed receipt back, refusals included; the server refuses a signed
request that is not the tool call it arrived with; the `Mcp-Method` header
must name the method; a delete answers `input_required` with the site's
approval challenge and goes through on the second round trip with a TIP
Approval. The agent's client pins the approved tool manifest's digest
(Section 15.2) and refuses to call a tool whose description changed until
the principal approves it again. The standard does not name the `_meta`
keys; the names used here are this example's own, listed in the module.

## Checked in Node with TIP's own crypto

`vectors/interim-v1.json` holds one signed example of every record the
interim profile adds (`tip-stop/1`, `tip-stop-ack/1`, `tip-seal/1`,
`tip-live/1`, `tip-interim-agent/1`, `tip-interim-key/1`,
`tip-challenge/1`, `tip-run-request/1`, `tip-run-admission/1`,
`tip-run-event/1`, `tip-run-stop/1`, `tip-run-stop-ack/1`,
`tip-interim-device/1`) and RFC 9162
proofs. `node verify_interim_vectors.js` checks them all with
`shared/crypto.js` and `@noble`, written separately from the Python code:
signatures, the FIPS 204 context on live statements, both signatures on
interim records, salted audiences, seal links and consistency, run
admissions, device records (the provider's signature under its FIPS 204
context, and the endorsing device's ES256 WebAuthn assertion with its flags,
relying party and origin), and four records that must be refused (96
checks).
`make_interim_vectors.py` writes the file.

## A shared limit that survives crashes

`durable_ledger.py` keeps the shared limit's rules (reserved + consumed +
leased never above the total) in SQLite: every reserve, commit, release and
lease is one transaction, the rule is also a CHECK constraint on the table,
and the journal is written with full sync. `test_durable_ledger.py` kills a
process inside each kind of transaction and finds the ledger exactly as it
was, races 12 processes for 5 units and gets exactly 5, and runs two hospital
sites against one ledger across a restart. A reservation left open by a crash
stays held until an operator releases it. Across hosts, the same tables and
transactions would live in Postgres.

## Specification and test vectors

[`SPEC.md`](SPEC.md) writes down every record: the envelope, the exact
signed bytes (canonical JSON, SHAKE-256 digest, ML-DSA-65), each record type's
fields and the receipt log. [`vectors/agent-records-v1.json`](vectors/agent-records-v1.json)
freezes the signed bytes of one record of each type, five canonical-form edge
cases where JSON writers differ, receipt inclusion proofs and records that
must fail. The Python code and TIP's own `shared/crypto.js` and
`shared/merkle.js` both check the same file, so a JS node or SDK can produce
byte-identical records:

```bash
python -m pytest -q test_vectors.py
node examples/agentic-provenance/verify_vectors.js
```

## Standards

[`STANDARDS.md`](STANDARDS.md) maps the records to the OWASP Top 10 for
Agentic Applications (2026), the IETF agent identity and audit drafts, the
post-quantum algorithms in use, and what the records can support under the EU
AI Act, India's DPDP Act 2023 and HIPAA, with the gaps stated.

## Run it

Python 3.11+ and a `cryptography` release with ML-DSA support (tested with 50.0.1).

```bash
cd examples/agentic-provenance
python -m pip install "cryptography>=50" pytest
python -m pytest -q                 # 518 tests; with Node and `npm install` at the root, 35 of them start a TIP node
python demo.py --export out/        # narrated run, writes evidence bundles
```

Cross-check with TIP's Node implementation (from the repository root, after `npm install`):

```bash
node examples/agentic-provenance/verify_with_tip.js examples/agentic-provenance/out/valid_edit.json
node examples/agentic-provenance/verify_with_tip.js examples/agentic-provenance/out/tampered_receipt.json   # expected to fail
```

## What the tests cover

| Area | Cases |
|---|---|
| Identity | another organization signing authority in a principal's name; a stolen chain used with a different key; a forged request signature; a principal with no TIP identity record |
| Authority | action outside scope; resource stretched by string prefix, dot segments or percent-encoding; sub-agent widening its own scope; sub-delegation from a key never delegated to; sub-delegation outliving its parent; repeated link (cycle); expiry; revocation by the principal; revocation by an unrelated party (ignored); revocation after the action (history stands); a published revocation the agent leaves out; a back-dated revocation; a site that ignores the registry |
| Activity | one-character content substitution; replay; stale or future-dated request; edit based on an outdated read |
| Record | edited receipt; receipt paired with another request; receipt missing from the log; receipt claiming a different log position; unknown decision label; malformed request bodies (signed refusal, no crash); request addressed to another site; checkpoint signed by another key; a site committing an action the chain does not authorize; missing delegation (indeterminate, not valid); content that differs from the commit; inclusion proofs across a longer log |
| Conformance | canonical JSON rules including UTF-16 key order; Merkle construction and the duplicated-leaf case; key and signature sizes; TIP-ID format |
| Post-quantum agility | every record names its signature and hash algorithm; an unlisted, missing or relabeled algorithm is refused even when the signature maths is valid |
| Accountability checks | published site keys, roles and rotation; Stop All that ends earlier Mandates for good, including back-dated records; human approval bound to one request; purpose on every Mandate; `unknown` for missing evidence; early warning before shared limits; personal record paths kept out of Receipts; concurrent edits from one base (see `test_conformance.py`) |
| Further checks | reconciliation of agent claims with Receipts; refusal on the next request at every gateway; signed conformance report; input and output fingerprints with Origin Codes; a shared limit ledger with escrow leases; retention profiles; ML-KEM-768 sealing (`test_conformance.py`) |
| TIP for AI Agents 1.11 and 1.12 | every Section 23.2 item (`interim_conformance.py`): mandate fields, live statements (stale, stopped, suspended, forked, narrowed), TIP Approval (wrong approver, no user verification, wrong device, not registered, reused, another request, another relying party or origin, a sign count that went back, too many challenges, asked only after every other check), approval devices (within the 24-hour wait, expired, registered late, an inactive or disputed provider, a forged endorsement, a synced credential, retracted, a chain over ten), refusals one node reports alone (a revocation without a verifiable transaction, an inactive TIP-ID, a key change, a retracted record), stop notices and acknowledgments, the emergency stop on a node with a key change, agent and key records (two signatures, two controllers, replaced keys, unbound origins, withdrawal), seals and forks, runs (missing, unknown, stale, stopped, expired, over `max_runs`), MCP tool calls (changed manifest, mismatched request, wrong header, forged receipt) |
| Education | scholarship over-reading, vendor support scope and window, grade changes after results day, back-dated certificates and re-issues, proctoring early warning and Stop All, a campus offline (`test_education.py`) |

Each safety check was also removed one at a time to confirm that at least one test fails without it.

## Design notes

**Exact bytes, not the CNA-2 fingerprint.** CNA-2 normalizes text so a published
post still matches its registered draft. It lower-cases and keeps only letters,
numbers and marks, so `balance=+100` and `balance=-100` share a CNA-2 hash.
That is correct for content matching and wrong for authorizing an action, so
requests commit to the SHAKE-256 of the exact bytes. The CNA-2 hash can still
link the result to a TIP content record. See also #327 (CNA-3).

**The verifier does not take the site's word.** Authority is re-derived from
the signed chain. A receipt that says "committed" for an action the chain does
not allow is reported as invalid, which makes the receiving side accountable too.

**Refusals are evidence.** Every decision, including refusals, is signed and
logged, so attempted impersonation leaves a record.

**Post-quantum, and ready to change algorithm.** Every signature is ML-DSA-65
(FIPS 204) and every hash SHAKE-256 (FIPS 202); nothing depends on RSA or
elliptic curves. Each record also carries `sig_alg` and `hash_alg` inside the
signed body, so the label cannot be stripped or swapped without breaking the
signature. Verifiers accept only the algorithms they list, which blocks
downgrades and lets a later migration (for example SLH-DSA for long-lived root
keys, as TIP already plans) add a new entry while old records keep verifying
under their own label. Anchoring log checkpoints on TIP would add independent
proof of when records existed, should any algorithm weaken in future.

**Missing evidence is unknown, not valid.** The verifier has three answers:
`valid`, `invalid` and `unknown`. Missing evidence (no checkpoint, no inclusion
proof, no request, an absent delegation, an unknown identity, or a directory
copy without the revocation registry, made with `directory.without_registry()`)
gives `unknown`, never `valid`. `invalid` is kept for something provably wrong,
such as a bad signature or a proof that does not reach the signed root, and
that still wins when other evidence is also missing. A gateway whose registry
is unavailable refuses to act. `INDETERMINATE` remains as an alias of `UNKNOWN`.

**Revocation comes from a trusted registry, not from the agent.** A revocation
counts when it is signed by the issuer of the revoked link or of any link above
it, and has been published to the registry (the identity directory here, a TIP
transaction in production). The gateway and the verifier both read the
registry, so an agent cannot escape a revocation by leaving it out of its
request, and a site that ignores the registry is caught by the verifier.
Revocations a requester presents are published before the check.

**A revocation takes effect when it is published, not when it says.** The
effective time is the later of the declared time and the first publication
time. Revoking stops new actions from that moment; a back-dated revocation
cannot turn an honest site's earlier receipt invalid. A revocation that was
never published cannot be dated, so verifiers ignore it.

**Stop All (simulated in this example, not live on TIP).** A principal can
stop every agent acting for it with one signed record:
`issue_stop_all(principal, principal_id, declared_at)`, published with
`directory.publish_stop(record, at_ms)`. From its effective time, every
gateway reading that registry refuses any request whose Mandate chain starts at
that principal and was issued at or before the stop, with a signed refusal
Receipt; other principals are unaffected. There is no resume record. People
press a stop when a key or device may be stolen, and the same key could sign a
resume, so a stop ends every earlier Mandate for good and the principal signs
new ones afterward (TIP for AI Agents 1.11, Section 23.2, item 17). A stop
does not change the key: a new Mandate signed after the stop with the same key
works. If the key itself may be stolen, the person should change it along with
the stop, so a thief holding the old key cannot sign a fresh Mandate (Version
1.12 lets a stop change the principal's key; here that is a separate key
rotation on the TIP-ID). The stop
uses the revocation rule: effective time is the later of the declared time and
first publication, so a back-dated stop cannot turn earlier Receipts invalid.
A Mandate that claims an issue time at or before the stop stays ended, so it
cannot be back-dated around it. Only the key registered for the principal's
TIP-ID can publish a stop. The verifier checks the registry at each Receipt's
time, so a site that ignored a published stop is caught. Limits: the registry
is in memory here (a TIP transaction in production), a Mandate's issue time is
the issuer's own claim, a stop does not cancel work an agent does outside
a gateway, and a gateway acts on a stop only once it can read the registry.

**Every permission can say what it is for.** Any Mandate can carry
`purpose` (`issue_delegation(..., purpose="pricing-review")`), not only one
with a personal-data exposure limit. The purpose belongs to the root Mandate:
a sub-Mandate may repeat it but cannot change it or add one, and a root
Mandate's purpose must equal its exposure purpose when it has both. Once a
Mandate states a purpose, every request under it must state the same one.
`SiteGateway(..., require_purpose=True)` goes further: a request without a
purpose, or under a root Mandate with no purpose (an exposure purpose counts),
is refused. The default stays `False` so existing Mandates keep working. The
verifier checks committed requests against the root Mandate's purpose; it
cannot know whether a site required purposes, since that is site policy.

**Human approval is a separate signature (simulated in this example, not live
on TIP).** A Mandate can list actions that
also need a person's sign-off: `issue_delegation(..., approval_required=["delete"])`.
Sub-Mandates inherit the list when they omit it and may add actions, but a
sub-Mandate that leaves one out is refused. The person signs an `approval`
record with their own TIP-ID (`issue_approval(person, person_id, request,
issued_at, expires_at)`), bound to the exact Action Request by its record id,
and the agent presents it with `gateway.submit(..., approval=record)`. The
gateway refuses the action when the approval is missing, is for another
request, has expired, is signed by a key other than the one registered for the
approver, comes from an identity registered as something other than a person,
or is signed by any agent key in the Mandate chain. A committed Receipt names
the approval id, and `evidence_bundle(..., approval=record)` carries it so the
verifier can repeat every check at the Receipt's time; without it the result
is `unknown`, and a site that committed without an approval is `invalid`.
Limits: the example cannot tell whether a person really read what they
signed, and an agent that controls a person's key can approve its own work.

**Each site publishes its receipt key.** `directory.register(site_id, key,
role="site")` publishes the key a site signs Receipts and Seals with, and
`directory.publish_site_key(site_id, new_key, from_ms)` rotates it: the old key
stops being the site's key at `from_ms`. The verifier refuses a Receipt or Seal
signed by a key that is not published for that site, by a key used outside its
published period, or by an identity registered with another role (`principal`
or `person`). Receipts signed before a rotation keep verifying. A role, once
given, cannot change. Identities registered without a role keep the earlier
rule (the registered key) so existing setups still work. Limits: a Receipt's
time is the site's own clock, so someone holding a rotated-out key could
back-date a Receipt into that key's period; anchoring Seals on TIP would close
this. Rotation times come from the registry as given.

**Receipts are bound to their log position.** An inclusion proof must have the
exact shape of leaf `log_index` in a log of the checkpoint's size, so a receipt
cannot claim one position while being proven at another. Requests can name
their receiving site (`audience`); a site refuses requests addressed elsewhere,
and can require an audience on every request (`require_audience=True`).

## Limits

- One machine. The tests start TIP nodes from this repository with consensus replaced by a queue the test commits; test identities and domain bindings are added to the DAG directly, as the node's own tests do.
- Without `TipNodeDirectory`, the identity directory and revocation registry are in memory; with it they come from TIP nodes.
- `decided_at` comes from the site's clock. Seals registered on TIP fix when a log existed, not when each receipt was decided; seals are site-signed and not witnessed (witnessing waits for TIP's ledger changes).
- A site could withhold a receipt. Agents keeping their own receipts, and seals registered on TIP with consistency proofs between them, narrow that gap; they do not close it.
- Requests without a valid signature still receive a signed refusal and a log entry, so a flood of junk requests grows the log. A deployment should rate-limit before the gateway. Replay keys are pruned after twice the clock-skew window.
- `audience` is optional unless the site sets `require_audience=True`; without it, a request could be replayed at another site within the skew window.
- A stolen agent key works until it is revoked, stopped or the delegation expires. Short validity windows, stop notices and live status limit the damage.
- Outside the interim profile, `tip-agent:` identifiers are illustrative; under it, agents are named by interim agent records registered on TIP. Ledger agent identifiers (`tip://agent/`) wait for TIP's agent transactions.
- The money and messaging verbs have no endpoint here, and tests use a software WebAuthn authenticator and an in-process live responder.
- Timing printed by `demo.py` is one machine, one thread, and re-signs the checkpoint on every receipt. It is indicative only.

## Possible next steps

1. Run the interim profile against one real workflow with a TIP test environment and a real second-device authenticator.
2. An A2A Agent Card signed by the controller, reusing the delegation chain.

License: TIPCL-1.0, see [LICENSE.txt](../../LICENSE.txt).

## Local assurance exercises (13 November)

The additional `test_assurance.py` cases use synthetic data only:

```bash
python -m pytest -q test_tip_agentic.py test_assurance.py
python benchmark.py --sizes 1000 10000 100000 --samples 100 --output benchmark.json
```

`assurance.verify_run` verifies the complete ordered receipt list against a
separately retained final signed checkpoint, detecting loss, duplication and
reordering. Use a fresh gateway log for each run. There is no signed run ID or
external checkpoint anchor, so an older checkpoint cannot establish that no
later receipts were withheld. This helper checks the log; use `verify_evidence`
for each action's authority.

`SiteGateway(..., evidence_sink=callback)` accepts an optional synchronous
callback that must return `True` after accepting a copy of the signed outcome.
An exception or missing acknowledgement stops the action before content and
local log mutation, and releases the reserved nonce for retry. Checkpoint
signing failure also leaves content and the log unchanged. Without a callback,
only the local in-memory log is used. The callback is trusted and must not
reenter the gateway. This is a serial in-memory demonstration: there is no
atomic transaction spanning a remote service and a durable content store.
A crash or content-store failure after evidence acknowledgement still needs a
prepare/commit and recovery design; an acknowledgement lost after remote
acceptance can leave remote evidence for an action that did not execute.

`assurance.EncryptedRecordStore` can replace `gateway.store` for a demonstration
of AES-256-GCM encryption with an independent key per record. A signed delete
removes the record key; ciphertext remains and prior audit receipts still
verify. Python key-reference removal does not guarantee erasure from memory,
backups or other holders. Keys and ciphertext are in the same process; this
is not a KMS. Logs still expose metadata and exact plaintext commitments, so
this example does not establish GDPR erasure or HIPAA compliance. No real
patient information belongs in these tests.

The benchmark separates bulk receipt signature rates from sampled complete
action latency at each prefilled log depth. It encodes real records to measure
sizes; it does not run 100,000 sequential full gateway actions. Measured on
one worker (Python 3.12, AMD EPYC), median added latency per action:

| Receipts in log | Before incremental log | After |
| ---: | ---: | ---: |
| 1,000 | 8.5 ms | 5.5 ms |
| 10,000 | 37.9 ms | 4.9 ms |
| 100,000 | 349.2 ms | 5.2 ms |

These are machine-specific samples, not capacity guarantees.

## Privacy convergence

Agents can each stay inside their own Mandate while, together, they assemble
data on more people than anyone approved. Three claim-preparation agents that
may each read "some patient records" can between them read every patient's
records. Budgets catch this for money; this extension catches it for people.

A root Mandate can carry `exposure: {id, purpose, max_subjects}`. The site
knows which stored records belong to which data subject (`gateway.subject_of`,
salted pseudonyms). For every principal and exposure id it counts the distinct
subjects touched by all agents, under one lock:

- an action that would bring in one subject too many gets a signed refusal;
- re-reading a subject already in the batch does not count again;
- the request's `purpose` must equal the Mandate's purpose;
- personal data is refused outright when the Mandate has no exposure limit;
- sub-Mandates can only narrow the limit, never rename or widen it, and a
  later root Mandate cannot reset an established limit;
- receipts record counts only (`subjects_before`, `subjects_after`), never the
  subject identifiers, and verifiers check that arithmetic.

`test_privacy_convergence.py` covers these cases with synthetic data. Limits:
counters are in memory and per gateway; the subject mapping is the site's own
and is trusted; the count is shared across agents, so a narrower child limit
is checked against the principal-wide total, not a separate per-agent count.
This is the database "aggregation problem" applied to delegated agents; it is
a design demonstration, not a HIPAA or GDPR compliance claim.

**Concurrent edits cannot overwrite each other.** Every edit or delete signs
the hash of the content the agent read (`base_hash`), and the gateway checks
and applies it under one lock. When two agents edit the same record from the
same base, the first commits and the second is refused with "resource changed
since the agent read it"; its signed refusal records the content it found.
Both Receipts verify, the log stays in order, and the second agent can re-read
and try again from the new base. A delete racing an edit behaves the same way.
This was already how the gateway worked; it is now tested explicitly,
including two threads released at the same moment. Limits: the lock is one
process; several gateway processes over one store would need the store
itself to compare and swap.

**Early warning before a shared limit.** When a committed action brings the
principal budget or a data-subject limit to the warning share or above
(`SiteGateway(..., warn_ratio=0.8)` by default), its Receipt carries
`warning: {kind, used, limit, ratio}` and the site adds an entry to
`gateway.alerts` naming the principal, the limit id and the Receipt. `ratio`
is a whole percentage (rounded down) because signed records refuse floats;
the comparison itself is exact. At 75% of a limit nothing is raised; at 80%
it is. Refusals never carry a warning, and nothing is alerted when the
evidence service does not acknowledge the action. If one action nears both
limits, the Receipt names the nearer one and both are alerted. The verifier
checks that a warning matches the Receipt's own counters. Limits: `alerts` is
an in-memory list for the site to read; it does not notify anyone, and a
verifier cannot tell if a site left a warning out.

**Personal record paths stay out of the log.** A path such as
`.../patients/p3/summary` names a patient, so it never goes into a Receipt.
For any resource in `gateway.subject_of`, or under a prefix in
`gateway.personal_prefixes` (useful for refusals of paths that do not exist),
the Receipt carries `resource_ref = SHAKE-256(pepper || resource)` instead,
and any refusal reason that would quote the path says `[personal resource]`.
The pepper is a site secret (`SiteGateway(..., resource_pepper=...)`, random
by default), so someone reading the log cannot hash guessed paths to find a
patient. Verification does not need the pepper: the Receipt already names its
request by record id, the agent signed the resource inside that request, and
the person presenting the evidence holds the request. So the request's
resource is what the Receipt is about, and a Receipt shown with another
patient's request fails as "different request". A party the site trusts with
the pepper, such as its auditor, can also pass
`verify_evidence(..., resource_check=gateway.check_resource_ref)` to confirm the
reference itself; a mismatch is invalid, as is a Receipt carrying both a path
and a reference. Limits: the reference is the same for every Receipt about the
same record, so a log reader can tell two actions touched one record without
knowing which; the request id hides the path only because requests carry a
random nonce; Mandates and requests in an evidence bundle still hold paths, so
bundles must go only to parties entitled to see them.

## Further accountability checks

**Reconciliation: what the agent says against what the site signed.** An
agent can keep its own log of signed claims, one per request it sent:
`issue_claim(agent, request, site, decision, before_hash, after_hash, at)`, or
`claim_from_outcome(agent, request, outcome, at)` to repeat the Receipt it got
back. `reconcile(claims, receipts)` pairs claims with Receipts by request id
and site and reports four kinds of difference: `missing` (a claim with no
Receipt, for example a Receipt the site withheld), `unclaimed` (a Receipt the
agent never claimed, such as the refusal of a replayed copy of its request),
`altered` (a claim and a Receipt for the same request that disagree on site,
agent, action, decision, before hash or after hash, with the field names), and
`invalid` (a claim or Receipt whose signature fails; with `directory=` a
Receipt must also carry the site's published key). `result.clean` is true only
when every list is empty. Receipts of other agents are ignored. Limits: the
comparison shows that two signed accounts differ, not which one is lying; an
agent that never logs a claim simply has unclaimed Receipts.

**How fast a revocation or Stop All takes effect.** Every gateway reads the
same registry before each decision, so the first request any gateway handles
after a publication is refused; `test_item11_every_gateway_refuses_the_very_next_request`
checks this for four gateways, for a Stop All and for revocations, with the
requests signed before publication. `python benchmark.py --propagation 2 10 50
--output propagation.json` times it: the clock starts at publication and stops
when the last gateway has refused its next request. One run on one machine
(Python 3.13, Intel Xeon 2.1 GHz, one thread):

| Gateways | Stop All: every gateway refused after | Revocation of every agent's Mandate: every gateway refused after |
| ---: | ---: | ---: |
| 2 | 4.5 ms | 7.4 ms |
| 10 | 29.6 ms | 56.6 ms |
| 50 | 128.3 ms | 788.9 ms |

Every gateway refused on its very next request in every run. These are
in-process timings, not network timings: the gateways share one in-memory
registry and handle their next request one after another, so the figure is
the time to process N requests, roughly 2.5 ms each. It says nothing about how
long a real registry update takes to reach a remote site; that is the delay a
deployment must measure. The revocation column grows faster because each
check verifies the signature of every published revocation (50 here), so a
real registry needs an index of revocations by Mandate id.

**A signed conformance report.** `python conformance_report.py --out
report.json` runs the checklist tests (`test_conformance.py` and
`test_education.py`, with the Node cross-check deselected and recorded as
such), then writes a signed report and the public key to `report.json.pub`.
`python conformance_report.py --verify report.json --key report.json.pub`
checks it. The field names follow in-toto and DSSE: the report is an in-toto
Statement v1 (`_type`, `subject` with a digest of every Python file of the
example, `predicateType`, `predicate`) using the in-toto test-result predicate
(`https://in-toto.io/attestation/test-result/v0.1`, with `result`,
`configuration`, `passedTests`, `warnedTests`, `failedTests`), carried in a
DSSE-style envelope (`payloadType`, `payload`, `signatures[{keyid, sig}]`)
whose signature covers DSSE's pre-authentication encoding. `skippedTests`,
`deselectedTests`, `exitCode`, `timestamp` and `toolVersions` are our
additions to the predicate. Subject digests carry `sha256` and `shake256`.
`verify_report(envelope, public_key_hex)` refuses a report with a bad or
missing signature from the trusted key, an unknown statement or predicate
type, a subject path that leaves the directory, or any subject file that is
missing or has changed since signing. A validly signed `FAILED` report
verifies and says `FAILED`. This is not Sigstore: the signature is ML-DSA-65
with a local key, with no Fulcio certificate, OIDC identity or Rekor log
entry, so the verifier must already trust the key, and nothing proves when
the report was made. The field names come from the in-toto and DSSE
specifications as described in our research notes, which did not re-open
those pages, so check them against the current specs before relying on them.

**Fingerprints of what an agent read and what it made.** This mirrors the
C2PA `c2pa.actions.v2` vocabulary where it fits ([CAI docs](https://opensource.contentauthenticity.org/docs/manifest/writing/assertions-actions)).
A create or edit request may carry `ingredients`, the content the agent read,
each an `{alg, hash, relationship}` fingerprint over the exact bytes
(`ingredient(content, "inputTo")`; `relationship` is one of C2PA's
`parentOf`, `componentOf` or `inputTo`). The field is called `ingredients`
because `inputs` already names upstream Receipts (item 27); an ingredient is a
bare fingerprint that no Receipt vouches for. A request may also declare how
the output was made: `digital_source_type` takes the IPTC NewsCodes URLs C2PA
uses, and only the two our research confirmed are mapped to TIP Origin Codes
(TIP Protocol Specification v5.0, Section 17): `trainedAlgorithmicMedia` to
`AG` (AI-Generated) and `compositeWithTrainedAlgorithmicMedia` to `MX`
(Mixed). For an AI-assisted edit (`AA`) the request states `origin_code="AA"`
directly. A stated code that disagrees with the source type, an unknown type
or code, malformed ingredients, or provenance fields on a read or delete are
refused. Every committed create or edit Receipt records `output_hash` (equal
to `after_hash`), plus the request's ingredients, source type and Origin Code;
the verifier requires all of them to equal what the agent signed.
`which_action_made(content_hash, gateway_or_receipts)` returns the first
committed Receipt that produced those bytes (a refusal that merely saw them
does not count; Receipts with a bad signature, or with `directory=` one not
under the site's published key, are skipped); the gateway keeps its signed
Receipts in `gateway.receipts` for this. Limits: the agent declares its
ingredients and origin, and nothing proves a model used only those inputs or
that the Origin Code is honest (TIP's dispute process exists for that); this
is not a C2PA manifest and embeds nothing in the content; and a later action
writing identical bytes is not reported as a second producer.

**One shared counter across sites, and what happens in an outage.** Budgets
and data-subject limits are counted per gateway by default, so two sites of
one principal could each spend the full budget. `shared_ledger.py` adds one
authority for such limits, `SharedLimitLedger`, keeping the invariant from the
EMILIA draft ([draft-schrock-ep-bounded-capability-receipts-06](https://www.ietf.org/archive/id/draft-schrock-ep-bounded-capability-receipts-06.html), Section 9),
`reserved + consumed <= total`, extended with `leased`. A gateway given
`shared_ledger=LedgerLink(ledger, site_id)` reserves at the ledger before it
signs a commit, moves the reservation to consumed after the commit, and gives
it back (`release`) when the action is refused or the evidence service does
not acknowledge it, so a refused or released reservation consumes nothing.
Distinct data subjects are counted once across sites: the ledger stores only
`SHAKE-256(limit id | subject pseudonym)`, so sites must use the same
pseudonym for a person. The ledger signs checkpoints (`ledger.checkpoint`,
checked by `verify_ledger_checkpoint`, which also checks the invariant). The
total is fixed by the first root Mandate; a later one with another total is
refused. For outages, a site can take an escrow lease while it can still
reach the ledger, `gateway.take_lease(principal, "exposure", id, units,
expires_at)`, signed by the ledger. While the ledger is unreachable the site
spends only that lease, never more, and only until the lease expires by its
own clock; no new lease can be taken during the outage. When it reconnects,
expired leases are settled first and the unused units return to the pool. A
lease that expires while the site is still cut off stays held at the ledger,
because the ledger cannot know what was spent (EMILIA keeps unknown outcomes
consumed for the same reason). With no lease, a data-subject limit always
fails closed with a signed refusal, "limit service unavailable"; a money
budget does too unless the gateway is set up with `budget_outage="open"`, in
which case it falls back to its own local counter and the Receipt says
`mode: fail-open`. Every committed Receipt counted this way names the ledger
and the mode (`ledger`, `lease` or `fail-open`). EMILIA leaves offline
spending out of scope and has no lease implementation, so the leases are our
extension, and EMILIA itself is an individual Experimental draft, not a
standard. Limits: this ledger is in memory and single-process
([`durable_ledger.py`](durable_ledger.py) keeps the same rules in SQLite,
across processes and crashes, on one host; neither is replicated); a site that re-reads a person offline counts them again against
its lease (over-counting, never under-counting); the verifier checks a
Receipt's own counters but cannot check them against the ledger or a lease
without those records.

**Retention by jurisdiction.** Rules disagree on how long records and logs
must or may be kept, so the example keeps the rule as data.
`RETENTION_PROFILES` holds four **configurable examples, drawn from our
research notes, not legal advice; check each against the official text
before relying on it**:

| Profile | Applies to | Minimum | Basis in our notes |
|---|---|---|---|
| `eu-ai-act-high-risk-logs` | logs | 6 months | EU AI Act Art. 19(1) and 26(6), "at least six months"; Annex III systems from 2 Dec 2027 ([AI Act Service Desk, Art. 19](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-19)) |
| `hipaa-documentation` | content | 6 years | 45 CFR 164.316(b)(2)(i), required documentation, not all health data ([eCFR](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C/section-164.316)) |
| `india-dpdp-rules-2025` | content and logs | 1 year, for entries from 13 May 2027 (IST) | DPDP Rules 2025 Rule 8(3), from a law-firm summary; the Gazette was not read ([Mondaq](https://www.mondaq.com/data-retention-and-deletion-under-the-dpdp-act-how-long-can-businesses-retain-personal-data-in-india/1844062)) |
| `ferpa-record-of-disclosures` | logs | as long as the record exists | 34 CFR 99.32(a), not re-fetched ([eCFR](https://www.ecfr.gov/current/title-34/subtitle-A/part-99/subpart-D/section-99.32)) |

A create or edit request may carry `retention: {profile, retain_until}`. The
gateway refuses an unknown profile, a `retain_until` earlier than the
profile's minimum from the decision time (calendar months, once the profile
is in force), or an edit that shortens an existing retention, and records the
retention in the Receipt (the verifier checks it equals the request). A
delete before `retain_until` gets a signed refusal; at or after it, the
delete commits. With `assurance.EncryptedRecordStore` as the store, that
delete destroys the record key, and every earlier Receipt and the whole run
still verify, because Receipts hold fingerprints, never the content. A
gateway can also name log profiles, `SiteGateway(..., log_retention=[...])`.
`gateway.purge_receipts(n)` then drops the stored bodies of the first `n`
Receipts only when none is inside a log minimum (and, for the FERPA example,
only once the record it is about is gone); otherwise it raises
`RetentionError` and changes nothing. Purging keeps the Receipt ids in the
Merkle log, so the root does not change and Receipts already handed out
still verify. Limits: there is no maximum-retention (GDPR "no longer than
necessary") enforcement, no legal hold, no erasure notice; an edit replaces
the earlier version, so a profile that must keep every version needs a
versioned store; and which profile applies to which record is the site's
decision.

**Post-quantum encryption of stored content.** ML-KEM (FIPS 203) only
establishes a shared secret; it encrypts and signs nothing. So content is
sealed with a KEM-DEM hybrid: `pq_seal(recipient_ml_kem_768_public_key,
content, context)` encapsulates to the recipient's ML-KEM-768 key, derives an
AES-256-GCM key from the 32-byte shared secret with HKDF-SHA256, and
encrypts. The header (`kem_alg`, `kdf`, `aead`, `key_id`, `context` and a hash
of the KEM ciphertext) goes into the key derivation and is authenticated as
associated data, so a changed ciphertext, KEM ciphertext, nonce or context,
or the wrong recipient key, fails to open. `SiteGateway(...,
seal_for=public_key_bytes)` seals every committed write for a recipient such
as an archive (context `site|resource`, kept in `gateway.sealed`), and the
Receipt records `sealed: {kem_alg, kdf, aead, key_id, ciphertext_hash}`: the
ciphertext's hash, never the plaintext. The recipient runs
`check_sealed(receipt, envelope, private_key)` to confirm that the envelope
is the one the Receipt names and that it opens to exactly the committed
content. Records now name `sig_alg`, `hash_alg`, `kem_alg`, `kdf`, `aead` and
`key_id`, which our research notes recommend for crypto inventories. Limits:
this is ML-KEM-768 alone, not the hybrid X25519 + ML-KEM-768 exchange the
notes recommend for a transition period (the X25519 half is not built);
the site still holds the plaintext in its own store (use
`assurance.EncryptedRecordStore` for that); there is no key management,
rotation or re-encryption; and the Receipt's `after_hash` is still an exact
fingerprint of the plaintext, so guessable content can be confirmed by
hashing guesses.

## Education

`test_education.py` runs six synthetic scenarios, one per template (E1 to E6)
in our research report on education. The numbers are scaled down (5 students
for 5,000) and every name, date and identifier is invented. We found no
documented case of an AI agent over-reading student records or changing
grades, so each scenario applies a human or vendor precedent to agents; that
step is our inference. Two education actions were added to the action set
without changing the others: `grade_change` behaves like `edit` (it needs
the signed base it changes) and `issue_certificate` like `create`.

- **E1, three agents and one scholarship cycle.** An income-verification
  vendor, a university eligibility bot and a document fetcher each read
  student credit records for one approved purpose. Each stays inside its own
  Mandate, but the shared distinct-student limit refuses the read that would
  take the total past it, a re-read of a student counts once, and reusing the
  records for "alumni outreach" is refused. This reflects India's APAAR, ABC
  and NAD records, 26.35 crore verified APAAR IDs as of 2 July 2026
  ([PIB](https://pib.gov.in/FactsheetDetails.aspx?Id=150693)), and the DPDP
  Rules' education relief, which is tied to purpose
  ([Storyboard18](https://www.storyboard18.com/digital/dpdp-rules-carve-out-key-exemptions-for-healthcare-providers-schools-and-childcare-services-processing-childrens-data-84208.htm)).
- **E2, vendor support access.** A support Mandate covers one district's two
  tables for a four-hour ticket window. Another table, another district, any
  access after the window, and any access after the vendor revokes the
  engineer are refused, each with a signed Receipt. This reflects PowerSchool,
  where a compromised support-portal credential and an engineer maintenance
  tool exported the students and teachers tables of customer districts,
  about 62 million people by the court figure
  ([TechTarget](https://www.techtarget.com/news/PowerSchool-data-breach-Explaining-how-it-happened/872445/)),
  and Illuminate Education, where a former employee's credentials still
  worked; the FTC finalized its order on 5 June 2026
  ([Hunton](https://www.hunton.com/privacy-and-cybersecurity-law-blog/ftc-reaches-settlement-with-ed-tech-provider-over-breach-of-student-data)).
- **E3, grade change after results day.** The results system publishes a
  signed `deadline` (`issue_deadline`, `directory.publish_deadline`); like a
  Stop All it takes effect at the later of its stated time and its
  publication. After it, a `grade_change` needs a separately signed approval
  from a registered person who is not an agent in the chain. A request that
  states an earlier time is judged by the gateway's clock, and the refusal is
  signed and logged. The verifier catches a site that committed a late change
  without the approval. This reflects the Baltimore City Public Schools report
  of 2 September 2021: grades entered after the grading window closed, at
  least 15 students passed improperly, and the district's fix that no single
  staffer controls grade entry and review
  ([WMAR-2](https://www.wmar2news.com/news/local-news/report-former-baltimore-city-school-administrators-altered-student-attendance-grades)).
- **E4, back-dated certificate.** With `SiteGateway(..., max_backdate_ms=...)`
  (5 minutes in the test, a design figure), issuing a certificate needs a
  signed `claimed_at`; if the document is JSON with an `issue_date`, the two
  must agree. A certificate claiming a date years before its log time is
  refused. A legitimate duplicate passes when it names the original Receipt
  (`reissue_of`) and claims the original's time; the verifier checks the
  original when the bundle carries it (`evidence_bundle(..., original=...)`)
  and answers `unknown` when it does not. This reflects the fake marksheets
  recovered from Monad University on 17 May 2025, sold for Rs 50,000 to Rs 4
  lakh each ([Careers360](https://news.careers360.com/up-fake-marksheets-degrees-recovered-from-private-university-in-hapur-university-chairman-arrested)),
  and a racket that sold at least 50,000 certificates backed by fake
  verification websites ([UNESCO IIEP ETICO](https://etico.iiep.unesco.org/en/pan-india-fake-degree-racket-busted-accused-sold-50000-certificates-universities-schools)).
  Neither source says dates were back-dated; that mechanism is our inference.
- **E5, a proctoring agent flags too many candidates.** Flags count distinct
  candidates against a session limit; with `warn_ratio=0.5` the third of six
  carries a signed warning and an alert. The institution then publishes Stop
  All and both proctoring agents are refused at both sites. The report bases
  this on the AI Act's stop "in a safe state" (Art. 14(4)(e)); no proctoring
  incident was sourced, and the rates are invented.
- **E6, one campus offline on results day.** Campus B takes a lease of 6 of
  the university's 30 daily advising reads. Cut off, it reads up to its lease
  (a re-read is free), is refused the next one, and cannot get a new lease;
  after reconnecting and expiry the lease is settled and the shared total
  stays within the limit. This uses the escrow leases above, our extension of
  the EMILIA draft.

Limits: the gateway cannot read dates inside arbitrary documents, only a
JSON `issue_date`; a deadline is the site's own record, so a site could leave
one out (the verifier only knows deadlines in the registry); the cross-log
check of ABC credits against NAD issuance in the report is not built.

## TIP Agent Conformance Checklist

[CONFORMANCE.md](CONFORMANCE.md) maps items 7, 15, 16, 27 and 2 to runnable
synthetic tests, records the status of items 3, 6, 11, 13, 17, 18, 20, 21, 22,
23, 24, 25 and 26 and of four further controls (shared counter, retention,
post-quantum encryption, education scenarios), each with its tests and
limits, and explains the local Agent Record, Mandate, Action Request,
Receipt and Seal terminology. Existing wire names and APIs remain compatible.
Stop All and human approval are simulated in this example only and are not
live on the TIP network; see TIP® for AI Agents Version 1.11, Section 23.2,
items 16 and 17, and the design notes above.

The gateway now uses an incremental Merkle log, a shared principal budget for
synthetic payments, cycle checks, Receipt-based output lineage and optional
Agent Record enrolment. See the checklist for the tested contracts and their
limits.
