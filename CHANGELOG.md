# Changelog

All notable changes to TIP Protocol are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added

**Node 2.10.0: deterministic commit rule, switched on at round R* (32,365,237)** (commit rule change, gated on a DAG round; every node must run this release before R*)

- From R* every node commits the same anchors in the same order from the certificates alone. Today's rule commits an anchor when a quorum of vote certificates has arrived at the moment a node checks, so nodes could commit different anchors and group records differently. The new rule decides each wave only from a complete view: a missing certificate means wait, never a timeout decision.
- A wave's anchor commits directly with V = n - Q + 1 distinct committee votes (3 of 6, 3 of 7; Bullshark's f + 1 when n = 3f + 1); earlier anchors commit oldest first when a later anchor's history reaches them.
- From R*: one certificate per (round, author), named by its batch; acks count only from committee members; a batch names a quorum of previous-round committee parents; a node never jumps to a round it cannot seal in. A committee change that no anchor able to order it can commit before it takes effect is refused instead of holding the rule.
- A far committee member keeps its round until its own batch is sealed (at most `PARENT_WAIT_MS`), so its certificates are referenced instead of skipped.
- Restart and snapshot install resume from the rule's last applied anchor; an anchor apply is one transaction.
- `DETERMINISTIC_COMMIT_ACTIVATION_ROUND` in `shared/constants.js` is 32,365,237. `TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND` and `TIP_DETERMINISTIC_COMMIT_BINDING_ROUND` override it on an isolated test network only.
- Before R* nothing changes: a read-only shadow of the rule has run on mainnet since 2.9.23, and its decisions were the same on all 8 nodes (December 24, 4,047 waves).

### Fixed

**Records a node accepted are no longer lost when it restarts under load** (mempool and own batch, both before and after R*)

- The records in a node's own uncertified batch are stored with it and go back to its mempool after a restart; settled or sealed records are not put back.
- A node's mempool expiry pauses while it is syncing or catching up, so records it accepted do not age out during a long snapshot install.

### Added

**Node 2.9.30: public content lookup, "is this file, text or page on the record?"** (read path and a node-local index, no consensus change, no activation date)

- `POST /v1/content/lookup` takes, per item, a file's exact SHAKE-256 (`exact`) and/or its tip-content-fingerprint output (`perceptual`) and returns exact matches (`match: "file"` by `media[].media_id`, `"content"` by the whole-record `content_hash`) and near copies (`"near"`, with the per-modality score). Up to 8 items and 10 cards each, retracted records and replies left out. Read-only, no-store, POST so hashes stay out of URLs and logs. Schema in `node/src/schemas/content-lookup.js`.
- Exact file matches come from a new in-memory `media_id` index on the content map, built from consensus state, so every node gives the same answer.
- New node-local index `phash_key32` (migration 030): each PDQ is cut into 8 chunks of 32 bits; a query probes each chunk and its one-bit neighbours (264 keys). Complete recall within Hamming 15, and tens of rows read per picture at a billion pictures. Keys are written with every picture row; rows from before the migration are filled in the background on boot from a saved cursor (`phash_key32_state`), and lookups use the 16-bit index until then. `node/src/perceptual/key32.js`.
- Bounded cost: candidate rows capped per modality (a full query is reported as `truncated`), audio matched on a 90-second middle window, at most 8 lookups at once (`TIP_LOOKUP_MAX_IN_FLIGHT`, then 503 `lookup_busy`), a 2 MB body cap (`TIP_LOOKUP_BODY_MAX_BYTES`) and its own limit of 30 a minute per IP or the API key's limit (`TIP_LOOKUP_RATE_LIMIT_MAX`).
- Counted by the lookup meter as `content_lookup`.
- A caller that answers for many visitors, such as the Verification Portal on the private network, is trusted only when its raw socket address is in `TIP_LOOKUP_TRUSTED_CALLERS` AND it sends `X-TIP-Lookup-Key` equal to `TIP_LOOKUP_TRUSTED_SECRET` (constant-time); never through Cloudflare or `X-Forwarded-For`. It gets `TIP_LOOKUP_TRUSTED_RATE_MAX` (30,000) a minute, its own in-flight budget (`TIP_LOOKUP_TRUSTED_MAX_IN_FLIGHT`, 4; anonymous callers 3) and skips the global per-IP limit for lookups. Keyless callers are counted per IPv6 /64.
- Match thresholds are unchanged (31 for pictures and video frames). Through `phash_key32` every copy within 15 bits is a candidate for certain and further copies usually are; video lookups probe 32 frames so one close frame is enough. An image query must carry its quality; codes below the quality floor (image 49, video 50) are never written to `phash_key32`, so flat or black frames cannot make one key point at millions of rows.
- Bounded lookup reads take rows in index order with no DISTINCT or ORDER BY, stop at the limit, and are cancelled after `TIP_LOOKUP_QUERY_TIMEOUT_MS` (1,500). Audio is matched on the densest 90-second window of the query.
- `phash_key32` writes run after the codes are saved, off the fail-stop persistence chain: a failure warns and never stops the node. The backfill cursor leads with `tip_ctid >=` so each batch is an index range on every driver, and a failed backfill retries from its cursor after 1 to 30 minutes.
- Lookups stay open during a consensus halt (they read only).
- Simulation on Postgres with 1,000,000 pictures: about 4,100 rows and 50 ms per lookup with the 16-bit index (54,000 rows and up to 14 s for blank-like pictures) against 1 to 23 rows and 3 to 20 ms with `phash_key32`, every copy within 15 bits found. `node/tests/sim/content-lookup-scale-sim.js`.

### Fixed

**Late gossip that consensus drops as stale is no longer forwarded** (network path only, no consensus change, no activation date)

- A batch older than the stale horizon (`VOTES_RETENTION_ROUNDS`), or a certificate the node already stores from `GOSSIP_STALE_CERT_ROUNDS` (50) or more rounds below its own, is ignored at the gossip check instead of being forwarded to every peer and dropped afterwards. A copy that arrives after gossipsub's 2-minute seen window counted as new, so a slow link draining its queue re-flooded old batches through the whole network: every node got busier, and the one with the least headroom stopped.
- Such a batch is no longer signature-checked either. Its seen mark stays, so later copies are dropped as duplicates.
- New counter `tip_network_gossip_stale_ignored_total`.

### Changed

**A production node env from `register-node.js` matches the fleet** (scripts only; no consensus,
schema or node change)
- `--production` now writes `TIP_HANDSHAKE_REQUIRE_V2=true` and `TIP_P2P_KEY_MODE=secret`, as
  every mainnet node runs, instead of the `.env.example` defaults meant for an older network.
- New `--region XX` (ISO 3166-1 alpha-2, written to `TIP_REGION`), required with `--production`:
  the example's `US` was right only for a US node.
- `--production` generates a random 48-character `DB_PASSWORD` for the node instead of a
  `CHANGE_ME` placeholder the operator had to replace. `TIP_PUBLIC_IP` stays a placeholder.

**Indian organizations register with their PAN; a company's identity stays its CIN** (scripts only; no
consensus, schema or node change)
- `register-org.js` and `attach-org-registry.js` take `--pan`, required for India. Its 4th
  letter decides the identity: a company (C) also passes its CIN, which stays its identity;
  a firm and an LLP (both F) are identified by the PAN, so one can never return as the
  other: an LLP also passes its LLPIN, which is checked too, and a partnership firm passes
  `--partnership-firm`; a trust or any other organization type is identified by its PAN. A person's or a Hindu
  undivided family's PAN is refused, and so is a GSTIN, naming the PAN inside it.
- Before registering, the scripts check every number the organization holds (a company's
  CIN and PAN, for example) against `GET /v1/identity/by-dedup-hash/:hash` and stop if one
  already backs an identity (`scripts/org-dedup-check.js`). Rules in
  `docs/ORGANIZATION_IDS.md`, section India.
- The partner bundle README states the network (mainnet; `make-secure-bundle.sh` switches it
  for a test bundle), says the classifier key is the partner's own while the metrics token
  is shared, and adds running the node key on one machine only and installing releases
  before their activation date.
- `scripts/org-key-handover.js` (new) puts an organization's credentials on one VP handover link once
  its node is registered: the key file kept with `register-org.js --no-handover` and its 12 words and,
  with `--node-dir`, the node key, node.env and the partner README, never a genesis (VP 3.36.0 carries
  them). It tells mainnet from the test network by the chain's genesis hash, which sets the README's
  network line and keeps a test metrics token off mainnet. It checks the words, the organization and
  its node on chain, and that node.env names this node, reads its key from `genesis-data/backups/`
  (`register-node.js --production`) and carries its secrets, then deletes the local key file;
  `register-org.js --no-handover` prints the next commands, `--partner` included. The partner README
  says everything arrives on that link and nothing is to be shared with anyone.

**Node 2.9.29: a held media allowance is given back when an upload ends without a record** (upload path only, no consensus change, no activation date)

- The billing service holds an allowed upload's size and any top-up credits until the node records the file. The node now calls `POST /api/media-quota/release` (`media-quota-client.release`) when an upload ends without a record: a signed abort of an uploading session, a failed finalize, an expired session in `cleanupExpired`, a document refused for its pages after the size check, or any other failure in init after an allowed size check.
- The call names when the upload began (`started_at_ms`), so a newer upload of the same file keeps its own hold. It runs only after the upload's signature or upload pass is verified, is never awaited, never throws into the caller, and an older billing service (404) or an unreachable one just lets the hold lapse after 25 hours.
- `402 media_quota_exceeded` details also carry `pending_bytes`, the room held by uploads in progress.

### Fixed

**A stalled cert-tail sync no longer freezes the link to that peer** (network path only, no consensus change, no activation date)

- A sync serve whose reader stops reading now ends after `SYNC_TOTAL_TIMEOUT_MS` (30 s) without a frame taken, aborts its stream and stops counting the peer as served. Before, `sink()` could wait for ever, and while it did the transport rebuild ("failing while a sync is in flight, not rebuilding") and the heartbeat eviction both stood down for that peer, so a weak link stayed dead until a restart. Seen on mainnet between two partner nodes for 2.5 hours.
- A serve that ends without delivering (stalled or reset by the reader) leaves no drain grace; a delivered one keeps it. Two serves to the same peer are counted separately, so one ending does not clear the other.
- A requester that gives up (stall or oversized reply) now resets the stream instead of closing it: yamux's close never tells the sender to stop, the reset does.

### Changed

**Node 2.9.28: identity search is indexed and shows organizations** (read path only, no consensus change, no activation date)

- `/v1/identity/search` reads prefix indexes (`node/src/services/name-index.js`) instead of walking every identity: O(log n) plus at most 2,000 reads per search, about 1 ms with 2 million people. The whole name is looked up first, so a common name still finds the exact person.
- A name matches when every query word starts a word of the name, in any order, ignoring accents and case. A piece inside a word no longer matches.
- The index is built when the service starts (in slices on a big network, with 503 until ready), kept current through `dag.onIdentitySaved` and rebuilt after a snapshot sync through `dag.onIdentitiesReset`. Each search counts as one TIP-ID lookup.
- Each result lists up to three organizations the person is an active member of, with their published names.
- Design for billions: `docs/IDENTITY_SEARCH.md`.

### Fixed

**Node 2.9.27: a review no reviewer decided closes with no penalty** (new tx type, gated
on `PRESCAN_REVIEW_CAP.CLOSE_ACTIVATION_MS` = 2026-12-17 16:08 UTC; every node, partners
included, on 2.9.27 before it)
- `PRESCAN_REVIEW_CLOSED`, node-signed, closes a review as "no reviewer decided". From
  activation it replaces the no-show cap's auto-confirm: the post stays `registered` with
  its label, with no score change, no creator window and no auto dispute. Anyone can still
  file an ordinary dispute, which gets a jury as usual.
- The same tx closes cap auto-confirms made before activation: one still in the creator
  window, and one escalated to a dispute that never got a jury, whether the window ran out
  or the creator escalated it by hand (posts stuck as disputed). The post goes back to
  `registered`, leftover `confirmed` cap slots close, and no score changes. A dispute with
  a jury seated, a verdict or a person as disputer is never closed this way.
- A creator can no longer escalate a review with no reviewer by hand ("Disagree with
  reviewer"): the request answers 409 `review_has_no_reviewer`. Request side only, so it
  holds from the moment a node runs 2.9.27.
- The review_id derives from the ctid, so the copies several nodes propose collide and
  one commits. New review state `closed_no_decision`.
- From activation, commit refuses the cap auto-confirm and an auto dispute from a cap slot
  in any state, so one built before activation cannot reopen a post the close ended.
- Dispute views show `closed_no_decision` (duplicate auto disputes included); the
  oversight view counts the case as resolved.

### Added

**Node 2.9.26: an organization changes a team member's roles** (new tx type, gated on
`ORG_MEMBER_ROLES_CHANGE.ACTIVATION_MS` = 2026-12-15 20:00 UTC; every node, partners
included, on 2.9.26 before it)
- `ORG_MEMBER_ROLES_CHANGED`, signed by the organization alone,
  sets an active member's `role` and optional `extra_roles` with the same rules as an
  invite (`ORG_MEMBER_ROLES` order, each once, at most four extras). Signed payload:
  `add_tx_id`, `changed_at`, `extra_roles` (when present), `member_tip_id`,
  `org_tip_id`, `role`. `POST /v1/identity/:org/members/roles`.
- Refused: before activation (`roles_change_not_open`, exactly as a node without this
  code refuses an unknown tx type), a membership that is not active, a signature not
  by the organization, the same roles (`roles_unchanged`), a `changed_at` older than
  15 minutes or not later than the last change applied (`roles_change_stale`), and a
  second change or a change after a removal of the same membership in one batch.
- `org_members.roles_claim` (migration 029) holds the last applied `changed_at`. It is
  strip-when-absent in the canonical row, so every row never changed hashes as before.
- `GET /v1/identity/:org/members` adds `roles_change_from_ms`; each row adds
  `roles_changed_at`. The oversight desk list reads all of a member's roles.

**Organization key files: 12 recovery words and a VP handover** (scripts only; no
consensus, schema or validation change, nodes never read these files)
- `register-org.js` locks the organization key file with 12 random BIP39 words
  (`tip-key-export-v3`, the same PBKDF2-SHA256 200k and AES-256-GCM as v2, only the
  password differs) instead of the date of incorporation or founding. The file never
  carries that date: no `incorporated` field, and a guard in `scripts/org-key-file.js`
  refuses a date field, a value equal to the date, or a warning that names it. The
  date is still used for the dedup proof and the Lab ledger.
- By default the script hands the written file and its 12 words to the VP
  (`scripts/vp-recovery-handover.js`, `POST <vp-url>/api/recovery/handover`, signed
  with the approving VP key like the Lab ledger calls), prints the handover link and
  its expiry for the organization's registered approver, deletes the local key file
  and does not print the words. `--vp-url` is required unless `--no-handover`, which
  keeps the file and prints the words once. If the handover fails, the file stays and
  the words are printed once.
- `readKeyFile` opens v3 files with the words and still opens v2 files with the date.
  `register-node.js --operator-key-phrase`, `generate-link-claim.js --key-phrase` and
  `attach-org-registry.js --org-key-phrase` take the words; the date options remain
  for older files. `lab-org-id.js --confirm` also accepts `--lab-id`, `--tip-id` and
  `--dedup-hash`, so a lost confirmation can be re-sent after the key file is gone.

**Node 2.9.25: several roster roles for one team member** (commit rule, gated on
`ORG_MEMBER_EXTRA_ROLES.ACTIVATION_MS` = 2026-12-13 20:00 UTC; every node, partners
included, on 2.9.25 before it)
- `ORG_MEMBER_INVITED` may carry an optional signed `extra_roles` next to `role`, for
  example `"role": "author", "extra_roles": ["editor", "reviewer"]`. It is bound into
  the signed payload only when present and only for a tx stamped at or after the
  activation time, so every one-role invite and every existing signature is unchanged
  (the `ORG_MEMBER_INVITED:base` vector still holds).
- Before the activation time a node ignores the field everywhere (signature, checks,
  storage), exactly as 2.9.24 does, so a fleet mixing 2.9.24 and 2.9.25 commits the
  same rows and the same state root through the whole rollout. Checked by
  `tests/sim/roster-extra-roles-mixed-sim.js` against the 2.9.24 code. From the
  activation time a 2.9.24 node would refuse an invite with extra roles, so the
  upgrade must finish first.
- Rules: 1 to 4 roster roles other than `role`, each once, in roster order
  (`400 extra_roles_invalid`). Before the activation time the API answers
  `409 extra_roles_not_open`. `TIP_ORG_MEMBER_EXTRA_ROLES_ACTIVATION_MS` overrides it
  on an isolated cluster.
- Storage: `org_members.extra_roles` (migration 028), the roles joined by ",", in the
  canonical row only when present, so every existing row keeps its hash.
- API: roster rows (`/members`, `/invites`, `/memberships`) gain `extra_roles` (`[]`
  when none) and `roles` (main role first); `authors_resolved[]` gains `member_roles`.
  The review desk accepts a member whose roles include `reviewer`.

### Changed

**Node 2.9.24: a restarted node fetches the certificates it missed**
(no commit-rule change, no activation date, no new message type; nodes may
upgrade one at a time and mix 2.9.23 and 2.9.24)
- A node that was down for a few seconds missed the certificates made
  meanwhile; later certificates naming them were parked and an anchor reaching
  them waited, then was skipped on that node only. Nothing fetched them.
- Now, every 5 seconds, a certificate parked for a missing parent for more than
  3 seconds, or an anchor waiting for missing certificates, makes the node pull
  certificates from just below the gap from one peer (rotating), through the
  ordinary catch-up sync request and the shared certificate check. Parked
  certificates and the parked anchor then resume. Counted under `backfill` in
  the consensus stats.

**Node 2.9.23: shared certificate checks, no lost records on restart, peer redial, history audit**
(no commit-rule change, no activation date, no change to messages between
nodes; nodes may upgrade one at a time and mix 2.9.22 and 2.9.23)
- Every path that stores a certificate (gossip, catch-up sync, snapshot
  install) now applies the same certificate checks. Refusals are logged and
  counted (`certs_rejected` in sync and snapshot stats). A batch a node already
  checked on arrival is not signature-checked again inside its certificate.
- When a node re-adopts its own certificate for a round, transactions of the
  batch it had cut for that round go back to the mempool instead of being
  dropped (#371).
- A restarted node finds its own recent certificates whose transactions never
  committed and keeps requeueing them (#363).
- A node redials every configured peer it is not connected to, on every
  peer-health tick, not only when it has no peers at all.
- A node with `TIP_API_ENDPOINT` announces it once it is ready and retries
  (1 minute, doubling to 10 minutes) until the chain shows it (#350).
- `GET /v1/debug/history-digest?from=&to=` fingerprints a node's committed
  history over a round range; `node/scripts/compare-history.js` compares
  several nodes and finds the first round where they differ.
- A read-only shadow of the next commit rule runs beside the current one and
  never orders, writes or sends anything. Its decisions and their agreement
  with the current rule are under `bullshark.shadow` in the stats, and
  `GET /v1/debug/shadow-digest?from_wave=&to_wave=` fingerprints them for
  comparing nodes. `TIP_SHADOW_DECIDE=0` turns it off.

**Node 2.9.22: the score change check starts on 2026-12-16**
(commit-rule change, activation `SCORE_CAUSE_CHECK_ACTIVATION_MS` = 2026-12-16
15:00 UTC on the round's certificate time, moved from 2027-01-06; every node
must run 2.9.22 before 2026-12-16 15:00 UTC)
- Only the start date of the 2.9.20 check changes. Every mainnet node has run
  the check in count-only mode since 2.9.20, and it counted no mismatches, so it
  starts three weeks earlier.
- Do not run any node on 2.9.20 or 2.9.21 between 2026-12-16 15:00 UTC and
  2027-01-06 15:00 UTC: those releases would judge score changes in that window
  by the old start date.

**Node 2.9.21: consensus messages cross missing links, handshake v2, optional secret network key**
(network change, no commit-rule change, no activation date; every node should
run it before the rollout steps below)
- A node accepts consensus messages that an authenticated neighbor forwards,
  so a node with a missing direct link to another node still reaches quorum.
  Forwarding happens only where a direct link is missing and adds no traffic.
  Counted in `tip_network_gossip_relayed_total`.
- Peers authenticate with a challenge-response handshake (v2,
  `/tip/handshake/2.0.0`), and every reconnect runs the full handshake. Trust
  belongs to the connection that completed it. Nodes still speak the older
  handshake to nodes that have not upgraded until `TIP_HANDSHAKE_REQUIRE_V2=true`.
- Optional secret network key per node, `TIP_P2P_KEY_MODE=secret` (default
  `derived`, as before; key file `<data dir>/p2p-ed25519.key`, override
  `TIP_P2P_KEY_FILE`). Nodes announce their network identity in a signed
  message, so peers recognize it across the network. `TIP_BOOTSTRAP_PEERS`
  entries may be addresses without a `/p2p/` part.
- Rollout order: (1) every node on 2.9.21; (2) once
  `tip_network_handshakes_v1_completed_total` stays 0, `TIP_HANDSHAKE_REQUIRE_V2=true`
  on every node; (3) address-only `TIP_BOOTSTRAP_PEERS`; (4) secret keys one
  node at a time. A secret-key node uses handshake v2 only. To undo step 4,
  set `derived` again on 2.9.21; do not go back to an earlier release.
- New metrics: `tip_network_handshakes_v2_completed_total`,
  `tip_network_handshakes_v1_completed_total`, `tip_network_handshakes_v1_refused_total`,
  `tip_network_handshake_busy_replies_total`, `tip_network_p2p_key_secret`,
  `tip_network_p2p_bindings_known`, `tip_network_gossipsub_internals_ok`,
  `tip_network_gossip_stream_gate` and others in `/metrics`.
- `register-node.js` writes `TIP_BOOTSTRAP_PEERS` entries as addresses without
  the `/p2p/` part, so they stay valid when a node changes its network key.
- Grafana TIP Networking dashboard: new section for handshake versions,
  relayed messages, ignored gossip, connection guards and network keys, to
  follow the rollout.
- `@chainsafe/libp2p-gossipsub` is pinned to 14.1.2.
- `/v1/debug/committee` no longer fails with a server error.

**Node 2.9.20: Score changes are checked against the record that caused them**
(commit-rule change, activation `SCORE_CAUSE_CHECK_ACTIVATION_MS` = 2027-01-06
15:00 UTC on the round's certificate time, env `TIP_SCORE_CAUSE_CHECK_ACTIVATION_MS`;
every node must run the release before the activation)
- From the activation a `SCORE_UPDATE` commits only when it matches the record
  that caused it. Before the activation nothing is refused: a mismatch is
  logged and counted in `tip_commit_score_cause_mismatches_total`, so operators
  can see it ahead of time. Refusals after the activation are counted in
  `tip_commit_score_cause_rejected_total`. History replays unchanged.
- The clean-record bonus measures its window from the start of the UTC day.

**register-node.js writes every founding node into `TIP_BOOTSTRAP_PEERS`**
(registration script only, no node change)
- The generated env used to list only the node named by `--node-url`, so a new
  node depended on that one peer to join and staff added the others by hand.
  It now lists every active founding node: the target first, then the rest
  from `/v1/nodes`, each address read from that node's `/health`. A founding
  node that does not answer within 15 s is named in the output for the
  operator to add; if `/v1/nodes` cannot be read, the target alone is written,
  as before.

### Fixed

**Test bundles carry the test genesis** (bundle script only, no node change)
- `make-secure-bundle.sh` dropped a `genesis.json` placed in a
  `generated/<partner>/` folder, so a test partner's deploy stopped at the
  genesis check. It now ships it when present; mainnet folders hold none, so
  mainnet bundles are unchanged. The partner README no longer says
  "production" in a test bundle and names the files as they appear in the zip.

**Node 2.9.18: Oversight no longer counts an escalated review as waiting on
the creator** (oversight view only, no consensus change, mixed versions are
safe)
- A review can stay `confirmed` after its dispute is filed. On mainnet two
  such reviews showed as "the creator window ended but the dispute was not
  opened" and as waiting on the creator, though their disputes were open.
  `GET /v1/oversight` now skips a confirmed review whose post already has a
  `CONTENT_DISPUTED`, the same check the escalation trigger makes.

### Added

**Node 2.9.19: Lab-issued organizations** (commit-rule change, activation
`LAB_ISSUED_ORGS.ACTIVATION_MS` = 2026-12-09 17:00 UTC, env `TIP_LAB_ISSUED_ORGS_ACTIVATION_MS`;
migration 027; every node must run the release before a Lab-issued registration is sent)
- An organization with no registry number yet registers with a Lab-issued ID
  (`TIPORG-<CC>-<12>-<2>`). `register-org.js --lab-issued --vp-url …`
  generates it, reserves it in the VP's ledger (signed with the VP key; an
  unreachable or refusing VP stops the run), registers, waits for the identity to
  commit, and only then confirms the TIP-ID to the VP. Only the dedup hash reaches
  the chain, and the identity carries the signed, optional
  `org_id_basis: "lab_issued"`. `scripts/lab-org-id.js` checks an ID, re-sends a
  confirmation once the identity is on chain, or voids a reservation that never
  reached the chain (the void carries `founded_on`, so the VP can refuse a typed
  date that differs from the reservation). Reference: `docs/ORGANIZATION_IDS.md`.
- `ORG_REGISTRY_ATTACHED` adds the real registry number's dedup hash to the
  same TIP-ID once the organization has one, and sets `org_id_basis` to
  `registry`. Signed by the VP that registered the org, cosigned by the org
  (`POST /v1/identity/:tipId/registry`, `scripts/attach-org-registry.js`).
- `GET /v1/identity/:tipId` returns `org_id_basis` for organizations, and
  `GET /v1/content/:ctid` carries it on `publisher` and each `authors_resolved`
  entry. Key recovery takes an optional, canonical `dedup_hash` so an attached org
  can prove either hash.
- Migration 027 adds the nullable `identities.org_id_basis`, hashed only when
  set, so existing identities keep their state-root leaf and signed bytes.
- The US state-number scheme now requires a real state code (`US-AI-…` no longer passes).
- From the same activation a dedup hash must be canonical (no leading zero, below
  the BN254 field order). A padded copy of a registered hash passed its proof and
  missed the dedup check, so it could have minted a second identity.

**Node 2.9.17: oversight view for the operator** (read only, no consensus change and no
activation; mixed versions are safe)
- `GET /v1/oversight`, always behind `TIP_OVERSIGHT_TOKEN` (403 when unset,
  401 without the bearer). One snapshot of every open content review (reviewer,
  age, when the 48h SLA hands it back, no-shows on the post, earlier
  reviewers), posts waiting or coming up, reviews waiting on the creator, every
  open jury and expert panel with each seat's commit and reveal state, whether
  a verdict is still reachable, per-person workload and missed deadlines,
  opted-in pool sizes, the review desk roster, and an attention list. It reads
  committed state with the protocol's own helpers and constants and emits
  nothing.
- Flags two ways a case can stall today: a dispute with no jury summoned (too
  few opted-in jurors, or the 24h auto-escalation, which files the dispute
  without drawing a jury), and a reveal deadline well past with no verdict.
- `TIP_OVERSIGHT_TOKEN` added to `.env.example` and to the credentials the
  node env generator never writes.
- Bounded cost, since the node is single-threaded and consensus shares the
  thread: one snapshot per 30s however many tabs ask; pool counts at most
  every 10 minutes and only up to 5,000 identities (listing every identity
  costs the square of the count); "can a reviewer be drawn" stops at the
  first match. Measured: 2 ms at mainnet size, about 20 ms at 190,000 txs and
  5,000 identities, about 130 ms at 200,000 and 20,000 (5.6 s before the
  bounds).

### Fixed

**Node 2.9.17: Jury History, the Inbox dashboard and the dispute list no longer crash on a
second row** (API reads only, no consensus change, mixed versions are safe)
- Eight read paths sorted transactions with `timestamp.localeCompare`, but tx
  timestamps are epoch ms numbers, so any list with two rows threw. Jury
  History failed for anyone summoned to a second case. Because the dashboard
  and the dispute list's appeal offers walk every verdict of the last 48 hours,
  one verdict on a post with two disputes broke `/v1/users/:tip_id/dashboard`
  and `/v1/disputes?tip_id=` for every user. A reviewer who disputed twice in
  one review window lost their review history.
- They now sort numerically (newest or oldest first as before) with `tx_id`
  as a stable tie-break. Covered by `tests/services/dispute-sort-numeric.test.js`.

### Changed

**Node 2.9.16: lookups by TIP-ID and CTID read per-owner lists** (API time
and replay speed only, no consensus change and no activation; every answer is
unchanged, so mixed versions are safe)
- The in-memory store (and the Postgres mirror) keeps lists of transactions by
  TIP-ID, by subject and by CTID, and of content by author and by byline.
  `getTxsByTipId`, `getTxsBySubject`, `getTxsByTypeAndCtid`,
  `getContentByAuthor`, `getContentBylined`, `hasVerification` and
  `hasDispute` read them instead of walking every row. TIP-ID, CTID, history
  and activity lookups, Trust Score replay and platform link commits no longer
  slow down as the network grows. On testnode (181,105 records) these lookups
  cost 20 to 50 ms of CPU each before.
- Each list returns rows in exactly the order of a walk over every row, which
  Trust Score replay relies on for timestamp ties.
- The lists are checked against one full walk when the node opens and after a
  snapshot install. A list that disagrees is switched off until restart and
  that kind of lookup walks every row, so answers never change.
  `TIP_INDEX_SELFCHECK` (0 to 1, test networks only) also compares that share
  of live lookups with the full walk.
- A write never fails because of a list: if working out a row's owners ever
  throws, the row is still saved, the list is marked broken and that kind of
  lookup walks every row until restart.
- Snapshot-install prunes (`pruneTransactionsExcept`,
  `pruneSupersededContentTxs`, `pruneCanonicalStateExcept`) pause the lists
  and rebuild them in one walk, so deleting many rows from long lists does not
  block the event loop. Rows with very long `authors[]` (possible before the
  byline cap) are indexed in one pass.
- SQLite (local development without Docker) keeps its current queries.

**Node 2.9.15: fast rosters, lookup counts, API keys, real client IPs** (API
time only, no consensus change and no activation; mixed versions are safe)
- Roster reads by organization, member and add tx use indexes on the in-memory
  store (and the Postgres mirror) instead of walking every org's rows, and
  return rows in the same order as before. SQLite already reads by index.
- An organization's email pool is counted in one pass over content and one over
  the mempool (`countEmailsByAuthors` on every store) instead of a full content
  summary per member, with the same totals.
- `GET /identity/:org/members` takes optional `limit` (1 to 500) and `offset`;
  without them the whole roster comes back as before.
- Lookup meter: TIP-ID resolution, CTID resolution, near-similar search and
  identity history/activity are counted per UTC day by record owner and API
  key, node-local and off the DAG. `tip_lookups_total{type}` in `/metrics`;
  `GET /metrics/lookups` (always behind `TIP_METRICS_TOKEN`) for the
  operator's billing service. Saved under the data dir every 5 minutes and on
  shutdown. Nothing about the person checking is kept. The data folder must be
  writable by the node's user (Docker: `sudo chown 1001:1001 data` on the
  host, since the compose bind mount is root-owned); otherwise the node warns
  once and counts in memory.
- Optional `X-TIP-API-Key`: checked by the operator's billing service
  (`POST /api/api-keys/check`, SHA-256 of the key only), cached; a valid key
  gets its own rate-limit bucket (`TIP_API_KEY_RATE_LIMIT_MAX`, default 6000
  per window, or the key's own limit); a refused key is `401 api_key_invalid`;
  a key that cannot be checked is ignored. Keyless requests keep the per-IP
  limit.
- `TIP_TRUST_PROXY` (hop count or proxy addresses) lets the limiter see the
  real client behind a proxy. Unset keeps today's behavior; `true` is refused.
- docs/API.md: the rate-limit section now matches the code, plus API keys,
  lookup counts and roster paging.

**Node 2.9.14: up to 25,000 team members, with absolute invite caps** (commit
rule, gated on `ORG_MEMBERS.SEATS_V2_ACTIVATION_MS` = 2026-11-30 16:00 UTC;
every node, partners included, on 2.9.14)
- Consensus seat ceiling: 1 member before `SEATS_ACTIVATION_MS`, 250
  (`MAX_MEMBER_LIMIT`) from it, and 25,000 (`SEATS_V2_MAX_MEMBER_LIMIT`) from
  `SEATS_V2_ACTIVATION_MS`, decided by the tx timestamp. The second step only
  applies once the first has, so a cluster pinned before the first stays at 1.
- Invites are capped in absolute numbers on top of the multipliers:
  `MAX_INVITES_PER_DAY` (2,500 in a rolling 24 h) and `MAX_OPEN_INVITES`
  (5,000). At every ceiling up to 250 these equal the multiplied values (250 x
  10 and 250 x 3 stay under them), so they only bind above 250. The API's own
  open-invite check uses the same cap.
- Seats inside the ceiling stay operator policy (`/api/team-seats/check`).
  A node still on 2.9.13 after the activation rejects a 251st member, so it
  only diverges if an organization actually passes 250 members. Operators keep
  every organization's allowance at 250 or below until all nodes run 2.9.14.
- `TIP_ORG_SEATS_V2_ACTIVATION_MS` overrides the second step on an isolated
  cluster only, like `TIP_ORG_SEATS_ACTIVATION_MS`; a malformed value refuses to
  boot. Both are now listed in `.env.example`.

**Node 2.9.13: a retraction costs 10 points, down from 50** (API time only, no
consensus change and no activation; mixed versions are safe)
- A voluntary retraction now takes 10 points off the author's Trust Score
  (`RETRACTION_PENALTY.DELTA` in `shared/constants.js`, read by
  `SCORE_EVENTS.CONTENT_RETRACTION`). The retract answer says `penalty: -10`.
- Genesis keeps `penalties.retraction: -50` as the founding record: changing
  genesis on the live chain is not an option. The value lives in code until
  `PROTOCOL_PARAM_UPDATE` governance ships.
- `GET /v1/constants` reports `penalties.retraction: -10`, the value the node
  applies, and a new `genesis_overrides` object names each code value beside
  its genesis value (`"penalties.retraction": { "genesis": -50, "value": -10 }`).
  VP's retract dialog reads this number.
- Why no activation epoch: the node that takes a retraction freezes the delta
  into the paired SCORE_UPDATE, and commit applies the frozen delta without
  re-deriving it, so every node commits the same score whichever version
  proposed it. Retractions already committed keep their -50. During a rolling
  upgrade a node still on 2.9.12 charges 50 for the retractions it takes.
- The Python reference node, the node's scoring page, the Grafana scoring
  dashboard, the specification v5.0, the creator and disputer journeys and the
  API notes say 10.

### Added

**Node 2.10.0: domain bindings by committee quorum** (consensus change behind `DOMAIN_QUORUM.ACTIVATION_MS`,
provisional 2026-12-15 00:00 UTC, with site snapshots; `TIP_DOMAIN_QUORUM_ACTIVATION_MS`
overrides it outside production)
- A `BIND_DOMAIN` is one node's attestation that it saw the owner's DNS record or
  well-known file. A binding or its renewal applies only once ceil(2n/3) of the committee
  have attested the same claim within an hour of the certificate time (4 of 5 today); the
  signed bytes are unchanged. Until now one node's check bound a site.
- Every node checks claims other nodes attested and attests too when the proof holds
  (`node/src/domain/co-attest.js`, retries within the hour, reconcile at start). A check
  or submit that fails (a full mempool) retries too, and committee membership is read for
  the latest round on every store.
- Canonical table `domain_attestations` (migration `019_domain_attestations`, keyed by
  domain and node, in the state root and snapshot install), on every store.
- `verify` / `renew` answers and `GET /v1/domain/:domain` show the attestations so far.

**Node 2.10.0: site snapshots, one owner-signed record per version of a whole website** (consensus
change behind `SITE_SNAPSHOT.ACTIVATION_MS`, provisional 2026-12-15 00:00 UTC; every node
upgrades before it; `TIP_SITE_SNAPSHOT_ACTIVATION_MS` overrides it outside production)
- New tx type `SITE_SNAPSHOT`: the site's owner, or an active member of the owning
  organization, signs 12 fields (domain, seq, prev_snapshot_tx, root, page_count,
  template_hash, profile `cf-web-1` or `cf-web-2`, wacz_hash, pack_hash, ai_signals_hash, captured_at,
  signer_tip_id). Every hash is SHAKE-256. An optional witness is the capturing VP's
  ML-DSA-65 signature over the same payload, carried as a VP cosignature.
- Commit rules, judged at max(tx time, certificate time): live binding and owner or
  member, chain (`prev_snapshot_tx` is the domain's latest, `seq` + 1, first wins, the
  loser is `site_snapshot_stale`), at least 10 minutes after the previous snapshot,
  `captured_at` later than the previous and not ahead of the commit time, witness VP
  registered and active (`site_snapshot_witness_invalid`). A snapshot's `registered_at`,
  which the 10-minute rule counts from, is the later of the tx time and its certificate
  time, so a backdated tx time cannot shorten the gap.
- Canonical table `site_snapshots` (migration `017_site_snapshots`, in the state root
  and snapshot install), on every store.
- `POST /v1/site/snapshot`, `GET /v1/site/:domain/snapshots`, `GET /v1/site/snapshot/:tx`
  (`docs/API.md`); the operator's plan is asked first (`POST /api/websites/snapshot`,
  fails open, a refusal is kept until `next_allowed_at`). The request carries `kind`
  (`pages` for a snapshot without an archive, `capture` with one), `pack_hash` and `seq`, so
  the operator applies website-page rules to pages snapshots and archive rules to captures;
  a refusal is kept per kind.
- Off-DAG pack ingest (node-local, advisory, rebuildable): after commit each node fetches
  the snapshot's fingerprint pack by `pack_hash` from `TIP_SITE_ARCHIVE_URLS`, and indexes
  it only if its SHAKE-256, header (domain, seq), page count and Merkle root match the
  record (`web.packRoot` over every page line, so a URL twice is refused too); off-site
  pages stay in the root but are never indexed; an unreachable pack retries with backoff
  (stored as `failed`, shown by the API as `pending` with `attempts` and `last_error`), a pack that does not match is refused for good (`mismatch`, shown as not
  verified); downloads stop at 64 MiB and unpacking at 256 MiB; tables `site_page` and `site_ingest`
  (migration `018_site_pages`, node-local).
- `GET /v1/site/:domain/page?url=&at=`: one page of the snapshot covering `at`, with a
  Merkle proof the node checks with `web.verifyPage`, and `changed` / `kept` against the
  previous snapshot. Snapshots that arrive by state sync are indexed per site in seq order,
  and a page indexed before its predecessor gets `changed` / `kept` worked out at read time
  from the predecessor's row, so every node answers the same.
- Private snapshots: an optional signed `visibility: "private"` (absent keeps the 12-field
  bytes). Nodes keep the record and root but never fetch or index the pack; page reads
  answer `404 site_snapshot_private`. Column `site_snapshots.visibility` (migration
  `020_site_snapshot_visibility`), omitted from the canonical row when null, so public
  rows hash as before.
- Old snapshots are pruned from each node's index: a site keeps its newest 12 indexed
  snapshots; an older one loses its page rows and the index rows no kept page uses (paced
  deletes; `tip_ctid` indexes, migration `023_index_ctid_lookup`). Its record stays on TIP;
  ingest state `pruned`, page reads `404 site_snapshot_pruned`.
- Indexing progress: while a node indexes a pack, `GET /v1/site/snapshot/:tx` answers
  `ingest: { state: "indexing", pages, total }` (pages indexed so far, refreshed about every
  2 s); a node that stops part-way resumes at its next start.
- Unchanged parts of a page are not indexed again. Each page has up to three kinds of
  part, stored and reused on its own: its main text (by `text_hash`), each distinct
  picture with a PDQ (by `media_id`), and its extras (by their content and the text they
  extend). A part whose content, fingerprint profile and site owner equal the same URL's
  part in the previous indexed snapshot points at that version's rows (`site_page_part`,
  migration `025_site_page_parts`, which replaces 022's single per-page pointer), so a new
  picture stores only the picture, new extras only the extras, and an unchanged page
  nothing. The ids leave out the template-dependent fields (`page_hash`, `paragraph_keys`,
  `text`): a pages snapshot and a capture of the same site have different page sets, so
  different templates, and still store an unchanged page once. A picture's rows sit under
  `<page key>#i<n>` and the extras' under `<page key>#x`; hits on extras keys still count
  toward the page's score with its text keys. Pruning works per part. Site cards name the
  snapshot that first archived the matching part and add `last_seen_seq`.
- Pack ingest never blocks consensus: the pack is hashed while it downloads, then
  unpacked, checked and given per-page Merkle proofs on a worker thread (capped heap,
  timeout on the check); pages are indexed in short slices, written one batch per table
  per slice (new store primitive `savePerceptualFingerprints`), and indexing waits while
  the node's write queue is long, so memory stays bounded and commits never queue
  behind a pack. A page read checks the proof stored at
  ingest (`site_page.proof`, migration `021_site_page_proof`, which clears pages indexed
  without one so they are rebuilt) instead of rebuilding the tree. A snapshot holds at
  most 1,000,000 pages; how many a node indexes is bounded by the pack caps.
- Page labels: each page keeps its own origin label (`origin_code` on its pack line,
  signed through `pack_hash`; `tip-content-fingerprint` 2.12.0 keeps it and its `readPack`
  refuses any code but OH, AA, AG, MX), so a capture or a later run never relabels earlier pages.
  A labeled pack's record must sign the label its pages derive (`MX` when they differ,
  absent while any page is unlabeled); a legacy pack's record labels every page, and an
  absent one states nothing. As for content, a label changes once within 24 hours of the
  first and is never removed (`label_locked`, `label_removed`); a first label is free.
  Page reads, URL cards and the new `GET /v1/site/:domain/pages` show each page's label;
  snapshot lists show `labels` and `site_label` (migration `026_site_page_labels`
  re-indexes the site index in seq order).
- Similar search: archived pages are found by text and pictures, and by documents
  through paragraph keys weighted by how many site owners hold them, needing at least 2
  distinct shared keys so one common phrase alone does not match; returned apart from
  content as `sites` (`GET /v1/content/:ctid/similar`) and `near_duplicate_sites`
  (`POST /v1/content/register`).
- Page signing: a registration may carry a `cf-web-2` web-page item (`web.pageFingerprint`,
  the fields of that page's line in a snapshot pack) whose `url` is one of its
  `registered_urls`. Its text joins text match and its paragraph keys sit beside the
  snapshot pages' keys, so a partial copy finds the signed page (`web_page` cards, the same
  2-key minimum). Checked and indexed on the node that takes the registration; no
  consensus change.
- Pack ingest refuses a pack whose `web_profile` is not the profile the record signs.
- tip-content-fingerprint 2.11.1 (`cf-web-2`, the v2.11.1 release tarball, SHAKE-256
  `466f00dc5a15ebf4ab7ad2054c1810f4d4f06d3b8ba5f47ff24b6ae1a8739611`). New packs are
  `cf-web-2`; only the page-text source changed, so `cf-web-1` snapshots still verify and
  both share one paragraph-key index. Adds parse5 7.3.0, loaded only by its HTML module,
  which the node does not use. Page proofs come from its `web.merkleTree`.
- A pack page's `extras` (text that loaded after the server HTML, library 2.11.0, outside
  the leaf) is searched as that page's: its paragraph keys sit beside the page's own and
  its text joins text match. The page's key total, its score for a copy of the signed
  text and `kept` count only the signed text. A page without extras keeps its index rows.
**Node 2.10.0: pages signed on the owner's own site skip the AI classifier** (API node
only, no consensus change: the skipped verdict is an ordinary `PRESCAN_COMPLETED`)
- A registration whose web-page item is on a live-protected site of the signer, or of an
  organization the signer is an active member of, completes at once with the skipped
  verdict, like an email. The origin is the owner's statement, and a site has thousands of
  pages: on the test network one site's 1,197 pages made 1,185 classifier calls in an
  hour, and pages over the classifier's 100,000-character limit retried forever.
- Web-page items for other sites, and plain posts on the owner's site, are scanned as before.

**Node 2.10.0: a snapshot can stand for the site's pages** (signed-field change to
`SITE_SNAPSHOT`, inside the 2.10.0 activation; existing payloads sign the same bytes)
- `wacz_hash` and `ai_signals_hash` are optional, signed only when present, so a snapshot
  built from page fingerprints alone (no replay archive, no archiver) is valid; it signs 10
  fields. `origin_code` (`OH`, `AA`, `AG`, `MX`) is a new optional signed field, the owner's
  origin statement for every page. Absent fields are null in `site_snapshots` and left out
  of the canonical row (migration 024), so state-root leaves of existing snapshots do not
  change. Golden vectors `SITE_SNAPSHOT:pages_only` and `SITE_SNAPSHOT:origin`.
- `GET /v1/content?url=` and `POST /v1/content/by-urls` add `site_page`: the URL's page in
  the newest public snapshot of its site this node has indexed (domain, version, capture
  time, signer, origin, page hashes), or `null`. Badges and the extension can read
  protection from a snapshot. Pages registered one by one keep working as before.

**Node 2.10.0: many URLs' records in one request** (API only, no consensus change)
- `POST /v1/content/by-urls` with `{ "urls": [...] }` (1 to 100 http(s) URLs) answers
  `{ results: [{ url, items }] }` in request order, where `items` are exactly the rows
  `GET /v1/content?url=` returns for that URL (exact match, every status, newest first).
  One store pass instead of a request per URL, for the VP's site batch. More than 1,000
  matching records is `422 too_many_records` (send fewer URLs), never a cut list.
- It is a read, so it stays open while consensus is halted, like a GET.

**Node 2.9.12: several roles for one person on a post** (commit rule, gated on
`AUTHOR_EXTRA_ROLES.ACTIVATION_MS` = 2026-11-29 04:15 UTC; every node, partners included,
on 2.9.12 before it)
- An author entry may carry an optional signed `extra_roles` next to `role`, for example
  `"role": "author", "extra_roles": ["editor", "reviewer"]`. It is bound into the signed
  payload only when present, so single-role entries and every existing signature are
  unchanged (new golden vector `REGISTER_CONTENT:with_extra_roles`).
- Rules: `role` is a roster role; `extra_roles` holds 1 to 4 other roster roles, each once,
  in roster order (`400 author_extra_roles_invalid`). Before the epoch the API answers
  `409 author_extra_roles_not_open` and commit drops it, judged at the round's certificate
  time. `TIP_AUTHOR_EXTRA_ROLES_ACTIVATION_MS` overrides it on an isolated cluster.
- `GET /v1/content/:ctid` `authors_resolved[]` gains `extra_roles` (`[]` when none).

**Node 2.9.10: a licensed organization's signed emails are one pool** (API time only,
no consensus change and no activation; mixed versions are safe)
- The billing answer to `POST /api/email-signs/check` may now carry
  `pool: { org_tip_id, limit, member_limit }` (VP sends it from January 1, 2027,
  A TIPCL-1.0 commercial license includes 5,000 signed emails a
  month for the whole organization, and each member can sign up to 500 of them).
- After the signer's own check (`limit`, 500 for a member), the node adds up the
  month's emails of the organization's TIP-ID and of its active team members on its
  own records, mempool included, and refuses at the pool's limit with
  `429 email_sign_pool_limit { used, limit, org_tip_id, resets_at, upgrade_url }`
  before any tx exists. One member may use most of the pool.
- The pool applies only to a signer who is that organization or one of its active
  members on this node; a removed member's emails do not count, and a missing or
  malformed pool is ignored. An older node ignores `pool` and still holds each member
  to `limit`.
- Tests: email-sign-limits gains 5 (pool full, room left, removed member, not a
  member, malformed pool).

**Node 2.9.9: an owner gives a protected site up** (consensus change, activation
`DOMAIN_RELEASE_ACTIVATION_MS`, 2026-11-17 18:00 UTC; every node, partners included, must
run 2.9.9 before it)
- `POST /v1/domain/release` with `{ domain, tip_id, released_at, signature }`. The
  owner signs `{ action: "domain_release", domain, released_at, tip_id }` (canonical
  JSON, ML-DSA-65, the same way as a domain claim) within 15 minutes of the request.
  The node checks the owner and the signature, then emits `UNBIND_DOMAIN` with
  `reason: owner_revoked`, carrying the release as a cosignature (`signer_kind:
  subject`). On commit the binding becomes `revoked`: the site stops being
  protected and whoever proves control can bind it again.
- New commit rule, judged at max(tx.timestamp, certificate time) so a backdated tx
  cannot skip it:
  - `owner_revoked` commits only with a fresh release signed by the binding's owner
    after the current binding (`409 release_before_binding` otherwise), so a release
    copied from the chain cannot remove the site once it is bound again;
  - `tip_id_revoked` commits only if the owner's TIP-ID is revoked;
  - other reasons are refused.
  - a released site takes only a claim signed after its last binding (`409
    claim_before_release` at register, verify and commit), so a claim copied from
    the chain cannot bind it again. "After" means later than both the binding's
    `claimed_at` and `verified_at`, since claim and release times come from the
    user's clock.
  Before the activation the original rule replays unchanged.
- `UNBIND_DOMAIN` gains the optional signed fields `released_at` and `tip_id`. They
  are absent from older unbinds, so the signed bytes of those are unchanged.

**Node 2.9.8: signed emails a month by plan**
- Before an email registration is written, the node asks the operator's billing
  service how many emails the signer may sign in a UTC calendar month
  (`POST /api/email-signs/check`, the same `X-TIP-Quota-Key` as the media quota and
  document page checks) and counts the signer's emails that month from its own
  records (the `include=summary` month counts) plus its mempool. At or over the
  allowance, once the service says the limit applies, it refuses with `429
  email_sign_limit` and `{ used, limit, resets_at, upgrade_url }`, before any tx
  exists. The count starts again at 00:00 UTC on the 1st.
- Asked only for an email, and only after the signature and every free check pass,
  so a plan cannot be probed unsigned. Posts are never counted.
- Fails open: an unreachable, slow or older billing service, or one whose limits
  have not started (`enforced: false`), lets the email through.
- API time only. Nothing about a tx, its hash or consensus changes, so no
  activation is needed and a node without the billing key behaves as before.
- The AI Lab's allowances: Free 100, Plus 500, Pro 1,000,
  Max 5,000, a commercial licence 5,000, enforced from 2026-12-14.

**Node 2.9.6: My Content sections, dates and search on the content list**
- `GET /v1/content` takes `kind` (`email` or `post`), `from` and `to` (registered_at
  range in ms) and `q` (search over the CTID, registered URLs and the public title,
  ASCII case-insensitive, only inside one `author` or `bylined` list). Filtering
  happens in the store, so a client asks for one page of the section it shows
  instead of paging through everything. Every store returns the same rows.
- `include=summary` with `author` returns the author's counts per month, posts and
  emails apart, on the same response, so the counts and the month index cost no
  extra request. `tz` (an IANA zone) sets the month boundaries, daylight saving
  included, so a record made just after midnight on the 1st lands in its month.
- Responses carry `applied` (the filters this node honored; an older node ignores
  the params) and each row carries `title` (up to 300 characters).
- Index `idx_content_author_time` on (author, registered_at, ctid), migration 016
  and schema.sql, built on start. An author's pages become an index range scan
  instead of a sort.
- Read-only. Nothing about a tx, its hash or consensus changes.

**Node 2.9.5: every new email record seals its sender, recipients and attachments**
- From `EMAIL_SEALS_REQUIRED_ACTIVATION_MS`, 2026-11-06 11:55 UTC (override
  `TIP_EMAIL_SEALS_REQUIRED_ACTIVATION_MS`, test cluster only), checked at API time and
  at commit: a new email must carry `from`, `recipients` or `all` (a Bcc-only email has
  `all` alone), and `attachments` (an empty list when there are no files), or it is
  refused with `email_seals_required` naming what is missing; an email whose subject
  and body normalize to nothing is refused with `email_empty`. Without these the
  receiver cannot tell a copy replayed from another address or re-sent to someone else.
  The node checks presence and shape; the values are the client's. Older email records
  are unaffected. Every node, partners included, runs 2.9.5 before the activation.

**Node 2.9.4: an email record is private and carries no checked claim**
- An email can register by its hash alone: `content_hash` and the seals, no
  `content`, so its text never reaches a node. The signature binds the signer
  to that hash; whoever holds the email proves a copy by hashing it. The CTID
  is the one the text would give, and sending the text still works for older
  clients. No media, fingerprints or non-text hint on that path
  (`email_hash_only_invalid`), and no links (`email_no_links`, refused
  already, since only 2.9.4 nodes accept the path at all).
- An email earns no registration credit (nobody can dispute it, so the credit
  could never be reversed) and its length is no longer put on the tx.
- New commit rules from `EMAIL_PRIVATE_ACTIVATION_MS`, 2026-11-06 11:15 UTC
  (override `TIP_EMAIL_PRIVATE_ACTIVATION_MS`, test cluster only): an email
  cannot carry `registered_urls` or `parent_url`, links cannot be added to it
  later (`email_no_links`), nobody can verify or dispute it, no node files a
  dispute on it (`email_not_verifiable`, `email_not_disputable`), and it is
  never reviewed: a flagged verdict is dropped, no review is triggered,
  claimed or confirmed (`email_not_scanned`, `email_not_reviewable`). Judged
  at the later of the tx and certificate time, so backdating cannot dodge it.
  Without these, any post could skip the AI scan by calling itself an email. Every node, partners
  included, must run 2.9.4 before that time or it forks.
- Records and list rows carry `origin_basis`: `self_declared` for an email
  (the sender's own statement), `open_to_review` otherwise.
- `extras.email` takes an optional `attachments` seal (64 lowercase hex), the
  attachments' bytes hashed on the sender's device and salted by the email's
  text, so a swapped attachment is caught. No file reaches a node; the node
  checks the shape only. Clients send it only once every node runs 2.9.4.


**Node 2.9.3: an email can seal its sender and its Bcc, privately**
- `extras.email` takes two more optional seals beside `recipients`, each a
  64-char lowercase hex commitment computed by the client: `from`, the
  sender's address salted by the email's text (only someone holding the email
  can test it), and `all`, To, Cc and Bcc under a secret only the sender
  holds, so nobody can test a Bcc address, a To or Cc recipient included. The
  node never sees an address.
- `v` stays 1 and any other key is still refused (`extras_email_invalid`).
  API time only, like the 2.9.2 gate, so replay never splits the network.
- Every node must run 2.9.3 before a client sends `from` or `all`: an older
  node refuses the registration as having unknown keys.
- `GET /v1/content` list rows carry `is_email`, so a creator's content list
  can label emails and leave them out of "no link yet" (an email has no link
  by design) without fetching each record.

### Fixed

**Node 2.10.0: in-memory store picture-hash and passage indexes no longer rescan on every insert**
- `savePhashCodes` rebuilt a set of every stored code on each call, and
  `saveDocumentPassages` scanned every holder of each key, so indexing slowed as the store
  grew (a 1,000-page snapshot took two minutes in tests). Both keep a key set now, like
  `saveMinhashBands`. The Postgres (Knex) store was not affected.

**Node 2.10.0: passage lookups stay on the index** (API and lookup speed only)
- Paragraph and document key lookups read 500 keys per query instead of 8,000.
  Postgres estimates a key far too common and turned a longer list into a full scan of
  `document_passage`: on the test network (8 M rows) a page with 1,827 keys took about
  5 s per query and 21 s per similar search, and each registration waits for that search.
  500 keys stay on the index (about 100 ms cold).

**Node 2.10.0: a signed page's similar search leaves out the signer's own site** (API and
lookup speed only, no consensus change)
- For a record with a web-page item, every match (text, paragraphs, pictures, video, audio)
  skips the signer's own records and the snapshot pages of sites the signer owned when each
  snapshot was taken, before any fingerprint loads. A site's pages share most of their text: on the test network a signed
  page drew about 1,000 own snapshot pages and 250 own signed pages as text candidates,
  against about 3 from anyone else, and each registration waits for that search.
- The paragraph match left out only keys the owner alone holds, so once another site held
  them the owner's own pages came back. A web-page item now skips them either way.
- Posts and documents still list the author's own records, and other signers still see the
  owner's pages.

**Node 2.10.0: a burst of registrations is slowed, not refused** (no consensus change)
- Registrations' fingerprint rows (a signed page writes one per paragraph key) go through
  one index lane that writes a registration at a time while the node's write queue is short,
  as snapshot indexing does. On the test network 67 big pages in 17 s wrote about 12,000 rows
  into the queue shared with commits, the oldest write fell 22 s behind and the node refused
  every registration for 20 s. Rows are never dropped: past 30 s, or with 2,000
  registrations waiting, they are written anyway.
- A verdict the busy node refuses (503) puts the prescan job back for a retry instead of
  failing it, so the record is not left pending until the 2-hour fail-open.
- A busy node's 503 carries `code` `persistence_backpressure` or `mempool_full`,
  `details.retry_after` and a `Retry-After` header; the message is unchanged.
- The node checks it can take the registration before reserving a website page, so a
  refused page no longer counts against the owner's plan.

**Node 2.10.0: picture lookups skip crowded hash chunks** (API and lookup speed only)
- A picture-hash chunk value (with its 1-bit neighbours) that more than 2,000 stored pictures
  hold is left out of the lookup (`IMAGE_MATCH.MAX_CHUNK_ROWS`); one capped count query per
  lookup finds them. Flat backgrounds and logos made a few chunks hold most of the index: on
  the test network (1.43 M picture codes, almost all from site snapshots) one picture drew
  52,555 candidates and 1.1 s of database time, now about 200. A near copy is still found
  through its other chunks; a picture whose every chunk is crowded lists no matches.

**Node 2.9.11: a snapshot install stays exact under load, and a diverged node that is
not ready recovers** (no commit-rule change and no activation; serving nodes first)
- A node that installed a snapshot while the network kept committing could end up
  with state no other node had, and never recover. Seen live on 2026-11-22: a mainnet
  node stayed in `catching_up` for 52 hours with one post missing. Commits ran during
  the install, its final reconcile deleted their effects but kept their tx rows, and
  replay skips a tx it already holds.
- Commit ordering (Bullshark and the peer-sync replay) pauses while a snapshot
  installs and resumes in order from the snapshot's cut. Nothing commits on a partly
  installed state (a failed install, or a reboot with the install marker set) until
  an install lands.
- Snapshot history is cut at the header on both sides. The serving node streams only
  the txs and commits at or below the header; the joiner refuses a stream that is not
  cut, replaces its commit and tx history with the snapshot's, drops local rotations
  past it, and aligns its commit frontier and anchor count to the snapshot exactly.
- Bulk-install writes are no longer lost: every queued write runs and is awaited in
  call order, and rows left when the install ends reach the database. Before, the
  mirror kept rows the database had lost and the parity probe fail-stopped the node.
- An install owns its state: resetting the anti-entropy guard no longer lets a second
  install start under a running one.
- A node that is not ready and still disagrees with ready peers on the same round
  after `TIP_SELF_SYNC_DIVERGENCE_GRACE_MS` (default 5 minutes, per join phase) treats
  it as divergence: f+1 halt, then majority recovery. Before, it graced the mismatch
  forever.
- A majority-confirmed recovery may install a snapshot older than a local head the
  network never made, so a minority node holding a stray commit can rejoin.
- Rollout: Lab (serving) nodes first, partners after. Under load an upgraded joiner
  refuses an uncut stream from an older server; an older joiner accepts a cut stream.
  No database migration and no wipe: a node that is already diverged recovers on its
  own after the upgrade.

**Node 2.9.7: an accepted transaction is never lost after its certificate is sealed**
- A tx answered 202 and sealed into the receiving node's own certificate could be
  lost when no committed anchor ever reached that certificate (the node skipped a
  round, and peers had moved on before the certificate arrived). The mempool was
  empty, no `tx_rejections` row existed, and cert GC deleted it later. Seen live on
  2026-11-10: two REGISTER_CONTENT txs returned a CTID that then stayed 404.
- Requeue (from `SEALED_REQUEUE_ACTIVATION_MS`, 2026-11-10 11:20 UTC, plus a
  10-minute clock margin; override `TIP_SEALED_REQUEUE_ACTIVATION_MS`, test cluster
  only): a node tracks its own certificates that carry txs, and 30 rounds after
  sealing puts any tx still not committed or rejected back at the front of its
  mempool, up to 3 times per tx.
- In-anchor dedup (new commit rule, same activation, judged on the anchor's BFT
  time): commit-handler processes a tx_id at most once per anchor. The original can
  still be ordered after a requeue (for example after a stall), and a second copy
  would otherwise run its derived-state effects twice. Before the activation nothing
  is requeued and nothing changes at commit. Every node, SS and Rooverse included,
  must run 2.9.7 before 2026-11-10 11:20 UTC: from 11:30 an older node would apply a
  duplicate copy twice and fork. A node with the override set logs a warning.
- No silent loss: just before cert GC prunes, the node records every tx in its own
  certificates there that was never committed or rejected as
  `sealed_never_committed` (node-local `tx_rejections`, not in the state root). Live
  from the upgrade; recorded only when the tx can no longer commit.
- Certificate parents are unchanged (round-1 only): linking older certificates was
  considered and left out, since a peer missing one would set our certificates aside
  and catch-up pulls only from its committed round.
- Counters: `sealed_txs_requeued`, `sealed_requeue_budget_spent`,
  `sealed_requeue_before_activation`, `sealedAwaitingCommit` (narwhal),
  `gc_unordered_txs_recorded` (bullshark), `in_anchor_duplicates_skipped`
  (commit-handler), also on `/metrics`.

**Node 2.9.4: exact-hash lookups no longer walk every record**
- `getContentByHash` on the in-memory store (the Postgres mirror on every
  federation node) scanned all content on each call: on every registration
  commit, every registration and every `GET /v1/content-matches`. About 14 ms
  at a million records, 54 ms at three million, on the single consensus
  thread. It now reads a content_hash index kept in step with every write.

**Node 2.8.2: a flagged post is no longer reassigned to reviewers forever**
- A HIGH/CRITICAL post whose assigned reviewers kept missing the 48 h SLA was
  reassigned every window with no end: one mainnet post went through 48
  assignments in three months, nobody acted, and nothing downstream could
  fire because escalation only follows a reviewer's decision. Once a post
  carries `PRESCAN_REVIEW_CAP.MAX_NO_SHOWS` (3) `sla_expired` recusals, the
  trigger stops assigning and emits a node-signed `PRESCAN_REVIEW_CONFIRMED`
  (`auto: true`, no reviewer, suggested origin AG). That opens the creator's
  existing 24 h window: accept the correction (-10) or let the existing
  auto-escalation file the dispute. History counts, so a post already past
  the cap closes on the first round after activation.
- A no-show auto-confirm pays no reviewer bonus on accept-correction, and the
  jury's reviewer bonus/clawback already skip a review without a reviewer.
- Commit rule change, gated on the round's cert timestamp:
  `PRESCAN_REVIEW_CAP.ACTIVATION_MS` (2026-10-29 12:00 UTC), every node on
  2.8.2 before then. `TIP_PRESCAN_REVIEW_CAP_ACTIVATION_MS` overrides it on an
  isolated cluster (warning-logged).

### Added

**Node 2.9.2: email registrations stay out of the classifier**
- An email registers as ordinary CNA-2.2 text (`content` is the subject, a
  newline, then the body) with `extras.email` in the signed extras, either
  `{ v: 1 }` or `{ v: 1, recipients }`, where `recipients` is a salted
  commitment to the To and Cc addresses made on the client. The node never
  sees the addresses. Any other shape is refused with
  `400 extras_email_invalid`.
- The node uses an email's text only to recompute `content_hash`. Its prescan
  job carries no text and an `email` flag, and the worker completes it at once
  with the verdict a locally skipped origin gets (probability 0.5, tier low,
  `skipped_locally`), so the text never reaches the AI origin classifier, a
  retry or the failover trigger. A text or document fingerprint item sent with
  an email is dropped before ingest and near-duplicate lookup; image, video
  and audio items are indexed as before. No log line carries the text.
- No consensus change: `REGISTER_CONTENT` and `PRESCAN_COMPLETED` keep their
  shapes, and the marker is checked only on the node that receives the
  registration. Clients should send email registrations only to nodes on
  2.9.2 or later, since an older node scans the text like any post.

**Node 2.9.1: plans limit how many pages of a document are fingerprinted**
- The operator's billing service sets the limit per TIP-ID (Free 300, Creator
  Premium 500, Media 10 GB 1,000, Media 25 GB 2,000 pages). A `cf-doc-1` item
  counts its pages or slides, otherwise one page per 1,800 characters, at
  least 1, the same rule and test vectors as the VP.
- `POST /v1/media/upload-init` takes an optional `doc_pages` (1 to 1,000,000,
  else `400 doc_pages_invalid`) and asks `POST /api/doc-pages/check` after the
  signature and media allowance pass; `POST /v1/content/register` asks for its
  largest document item after signature verification and before anything is
  written. Over the limit, both answer `413 document_pages_exceed_plan` with
  `details: { pages, max_pages }`. The same file still registers by exact hash
  only, without its document item.
- Opt-in through the media quota url and key; fails open (disabled, slow,
  down, malformed or non-2xx, including a VP without the endpoint, lets the
  document through). Clients that send no `doc_pages` and registrations with
  no document item never call the billing service.
- No consensus change: the check runs only on the node that receives the
  upload or registration. Deploy the VP first (it serves
  `/api/doc-pages/check`); against an older VP the node gets a 404 and lets the
  document through. The VP starts refusing on 2026-12-03, 30 days after the
  TIP Acceptable Use Policy announced it.

**Node 2.9.0: text matching finds reworded copies, and documents match by shared text**
- Text near-duplicates: the `b42r3` LSH scheme (42 bands of 3) shortlists 84%
  of copies at 0.3-0.4 similarity and 100% at 0.4-0.5, where `b32r4` found 34%
  and 79% (test cluster, 23,600 texts). Opt in with `TIP_TEXT_LSH_SCHEME=b42r3`
  (default `b32r4`). A scheme the node has not indexed is built in the
  background from stored fingerprints once the node is up, resuming after a
  restart and retrying after a failure; text matching for it is off until the
  index is complete (seconds at mainnet size). `TIP_TEXT_LSH_SHADOW` indexes and
  times a second scheme without answering, for measurement only.
- Every text component of a record is checked, so a caption after an image is
  matched; a char-tier text item must carry 128 MinHash values
  (`fingerprint_text_invalid`). Metrics `tip_text_lsh_*`.
- `GET /v1/content/:ctid` computes the similar cards only with
  `include=similar` (the VP asks; the extension never read them). Deploy the VP
  with this first: older nodes ignore the parameter.
- Documents (`cf-doc-1`, VP document uploads): a document fingerprint is
  accepted (at most 2,000 pages, 8,000,000 characters, 8,000 chunks, 1.5 MB),
  indexed by whole text, passages and scanned pages, and listed by
  `/v1/content/:ctid/similar` when it shares at least 300 characters, the same
  wording or a scanned page, ranked by shared text with text many owners hold
  (licences, disclaimers) weighted down, never by a list. A document and a post
  with the same text find each other. `include=fingerprints.document` serves
  the item. `TIP_DOC_PASSAGE_MAX_OWNERS` (default 500) skips very common text
  when finding candidates. OCR stays off at registration.
- Node-local tables `document_text` and `document_passage` (migration 015);
  library tip-content-fingerprint 2.7.1. No consensus change: fingerprints and
  their indexes are off chain, so nodes on either side of the release agree on
  state. Only the node that receives a registration indexes it until
  fingerprints are shared between nodes.

**Node 2.8.3: registered again, the first author hears about exact copies**
- When someone unconnected registers the same content again (same normalized
  `content_hash`: the text after TIP normalization plus byte-identical files
  in the same order), the first author gets one Inbox item per record,
  `content_registered_again`, high priority for a fresh copy of substantial
  content and normal for short text. Its button opens the compare page on the
  newest copy.
- Record pages carry `registered_again` (on the first record, every later
  copy) and `registered_first` (on a copy, the earlier record).
  `GET /v1/content-matches?hash=` lists the live records with a hash, for the
  "Already registered" question clients ask before signing.
- Never a copy: the same TIP-ID, an organization and the people on its team
  when the later record was registered (leaving later changes nothing), a
  shared byline author, replies, and text that normalizes to nothing (only
  emoji or punctuation) with no files.
- Read side only, not consensus: nodes on either side of the release never
  disagree about state. Copies registered from
  `REGISTERED_AGAIN_ACTIVATION_MS` (2026-10-31 12:00 UTC) count, so a node
  that upgrades later still reports copies made since then.
  `TIP_REGISTERED_AGAIN_ACTIVATION_MS` overrides it outside production.

**Node 2.8.2: review desk, a named reviewer can take over an open review**
- Roster members of the genesis organization (the AI Lab on mainnet) holding
  the `reviewer` role form the review desk. A desk member takes over any open
  review at once with a reviewer-signed `PRESCAN_REVIEW_CLAIMED`
  (`POST /v1/reviews/:id/claim`): the open slot closes as `claimed_over`, which
  is not a no-show for the replaced reviewer, and a new slot opens assigned to
  the claimer with its SLA starting at the certificate time.
- Nobody claims a post they signed or are listed on as an author. Another
  org's `reviewer` role grants nothing, and nobody assigns a reviewer to
  someone else. Desk membership is managed with the existing roster invite,
  accept and remove flow.
- A desk member can also pick up a flagged post that is due for review but
  never got a reviewer (empty or exhausted volunteer pool): the same
  transaction names the `ctid` instead of a review (`POST /v1/reviews/claim`),
  accepted only on the automatic trigger's own rule (Original Human, high or
  critical, past the creator window, no live review). Both pools were empty on
  mainnet and the test cluster, so without this nothing was claimable.
- `GET /v1/reviews/open` lists open assignments and posts waiting for a
  reviewer, with their idle time; with `?reviewer_tip_id=` each row says
  whether that person may claim it. Under `upcoming` (read-only, not in
  `count`) it lists flagged posts still inside the creator window with the
  time each opens for review (`claimable_at_ms`, `opens_in_ms`).
- Commit rule change, shipped with the no-show cap under the same
  `PRESCAN_REVIEW_CAP.ACTIVATION_MS` (2026-10-29 12:00 UTC).

**Node 2.8.1: document uploads (PDF, DOCX, PPTX, XLSX, ODT, ODP, ODS, EPUB, RTF)**
- No consensus change and no activation date: nodes can upgrade in any order.
  Roll the nodes a VP uploads to before deploying that VP's document support,
  or its document uploads fail with `415 mime_invalid`.
- Documents upload and register as media like images and video: both the
  single-request and the presigned multipart path, streamed and hashed without
  buffering, counted in the media quota, capped by a new node-local
  `max_document_bytes` (default 1 GiB, `TIP_MAX_DOCUMENT_BYTES`, 0 disables;
  shown in `/health` `media_limits`).
- The type comes from the bytes: `%PDF-`, `{\rtf`, and for ZIP containers the
  member names (OpenDocument/EPUB `mimetype` entry, OOXML
  `[Content_Types].xml` plus `word/`, `ppt/` or `xl/`). The upload keeps the
  file's first 64 KiB and, for a ZIP, its last 1 MiB, so a document whose
  names sit at the end is still recognised. Plain archives, macro-enabled
  OOXML and legacy `.doc`/`.ppt`/`.xls` are refused (415).
- Not scanned by the classifier yet: documents are never sent to it, the
  text and other media of the post still get a real verdict, and each
  document's `media_results` entry carries `probability: null` with provider
  `document_not_scanned` (already valid for every node, so no activation
  date). A document-only post resolves to content type `text` and, with no
  text, gets a skipped verdict that is never flagged.
- A document fetched over the `fs` transport is a forced download
  (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`).

**Node 2.8.0: website protection and owner takeover (consensus, two activation dates)**
- Website protection, active from **2026-11-01 00:00 UTC**
  (`WEBSITE_PROTECTION_ACTIVATION_MS`): a personal TIP-ID may bind a domain as
  well as an organization; a live binding stops any other signer registering
  that site's pages; `www.x` and `x` count as one site; a binding past its
  `expires_at` no longer blocks a new owner. Domains where many people publish
  under one name (`SHARED_HOST_DOMAINS`: x.com, github.io, medium.com, ...) never
  protect pages.
- Owner takeover, active from **2026-11-15 00:00 UTC**
  (`URL_TAKEOVER_ACTIVATION_MS`): the owner of a protected site (or an active
  member of the owning organization) registering one of its pages takes the
  address over from a record by anyone else; that record keeps its CTID but
  loses the address. Content transactions carry the new `url_takeovers` field
  only from this date.
- Both rules are judged on the later of `tx.timestamp` and the certificate
  time, so every node decides the same way; before the dates the node behaves
  exactly as 2.7.9 (no new field, same validity, same state root), which is
  what makes a rolling upgrade safe. **Every node, partners included, must run
  2.8.0 before 2026-11-01 00:00 UTC.**
- Optional website page allowance at registration, asked of the operator's
  billing service (`TIP_WEBSITE_PAGES_URL` / `_KEY` / `_TIMEOUT_MS`, falling
  back to the media quota URL and key). Unreachable billing lets the page
  through.

**`scripts/upgrade-node.sh`**: the gated one-node upgrade we run on every
release (checkout tag, rebuild, stop, root gate against an untouched peer,
start only on MATCH, wait for `/ready`), committed instead of living in `/tmp`
on each box.

### Changed

**Operator runbooks leave the public repo.** Node registration, key
distribution, S3 setup, log shipping and partner emails are now delivered by
The AI Lab team as part of a guided join; `docs/DEPLOYMENT.md` describes the
process and the requirements. `make-secure-bundle.sh` also accepts Ubuntu's
`7z`, `register-org.js` prints the org type, and the unmaintained
`seed:python` script is gone.

### Fixed

**Node 2.8.0: the reg-credit cap epoch default is the mainnet epoch**

`REGISTER_CREDIT.CAP_ENFORCE_ACTIVATION_MS` now equals the epoch mainnet
activated the cap with (2026-07-23 20:00 UTC), which the fleet had been pinning
through `TIP_REG_CREDIT_CAP_ACTIVATION_MS`. A new node no longer needs that env
line (or `register-node.js --reg-credit-activation-ms`) to agree with the
fleet; the override stays for networks that activated at another time. No
behaviour change on nodes that already carry the env value. `.env.example` and
the registration and deployment docs drop the "read it off a node" step.

### Added

**Node 2.7.9: built-in status page and public node registry**
- `GET /status` on every node: one page, no key, refreshed every 3 s, showing
  this node (id, version, uptime, join state, endpoint, memory, chain id),
  the chain (round, committed round, state root, committee, mempool), a
  checklist that turns green only when the node is reachable, the database
  reads, consensus runs, it is caught up, there is no fork halt, it has peers,
  at least one of them is a genesis node, every peer shares its state root,
  rounds advance and its endpoint is announced, and a peer table with the
  registry name, rounds, root and whether it agrees with this node.
- `GET /v1/nodes`: the on-chain node registry (id, name, status, endpoint,
  operator, founding flag, registered_at), never keys. Feeds the page and
  replaces the hand-kept node sheet.

### Changed

**Node 2.7.8: posts self-disclosed as AA/AG/MX are scanned too**
- The prescan skipped every non-OH registration and wrote the neutral 0.5
  verdict (`classifier_providers_used: skipped_locally`), which the public
  record shows as a plain 0.5 nobody can tell from "uncertain". The
  classifier now scores every origin; the result is information only, non-OH
  posts are never sent to a reviewer. `TIP_CLASSIFIER_SCAN_NON_OH` defaults to
  `true` in the template and the client; `false` restores the skip.

### Added

**Node 2.7.7: fewer fingerprint prompts during media upload.**

**Node 2.7.6: optional biometric commitment on identity registration**
- `REGISTER_IDENTITY` accepts an optional VP-signed `biometric_commit` (64-char
  lowercase hex, a SHAKE-256 commitment the VP computes over its off-DAG face
  template). The node treats it as opaque: validated for shape, bound into the
  signed payload with the strip-when-absent rule, mirrored onto `tx.data`,
  persisted on `identities` in every store and projected into
  `state_merkle_root`. Identities without a commitment sign and canonicalize
  byte-identically to before, so existing records and roots are unchanged.
- Migration `014_identity_biometric_commit` adds the nullable column.
- Rollout: every node must run 2.7.6 before the VP enables biometrics
  (`VP_BIOMETRIC_ENABLED`). A node on an older build drops the field when it
  rebuilds the signed payload, rejects the VP signature and forks on that
  registration; there is no activation epoch, the fleet upgrades first.

### Fixed

**Node 2.7.5: team seats hold under simultaneous accepts**
- Plan seats are enforced at the API, and the check counted only committed
  members, so several people accepting at once could each find a free seat and
  all commit (a free org could reach 6 members, Team 5 could reach 15).
  Admission now runs one at a time per org and counts this node's relayed but
  uncommitted acceptances and invites, released when the row lands or after
  120 s.
- The seat client shares one request among concurrent callers, answers from
  memory for 30 s after a failed call instead of waiting out the timeout
  again, evicts least recently used, and `peek` refreshes in the background.
- A `TIP_ORG_SEATS_ACTIVATION_MS` override logs a warning on start: it is a
  consensus gate and forks a node whose value differs from the fleet.

### Added

**Node 2.7.4: 2 free team seats, paid seats from the operator's billing service**
- Consensus seat ceiling: 1 member before `ORG_MEMBERS.SEATS_ACTIVATION_MS`
  (2026-10-19 16:00 UTC), `MAX_MEMBER_LIMIT` (250) from then on, decided by the
  tx timestamp. A commit-rule change: every node must run 2.7.4 before the
  activation, or it rejects a second member and forks.
  `TIP_ORG_SEATS_ACTIVATION_MS` overrides it on an isolated cluster only.
- Inside the ceiling, seats are operator policy at the API. With a billing
  service configured (`TIP_SEATS_URL`/`TIP_SEATS_KEY`, defaulting to the media
  quota url and key) the node asks `POST /api/team-seats/check` and admits
  invites and acceptances only within the org's allowance; without one every
  org gets `FREE_MEMBER_LIMIT` (2). Past it: `409 member_limit_reached` with
  `details: {limit, plan, upgrade_url}`. `GET /identity/:org/members` adds
  `plan` and `upgrade_url`.
- An outage never takes seats away (last known answer, else free), and a
  lapsed plan removes nobody.

**Node 2.7.3: optional monthly media allowance at upload-init**
- With `TIP_MEDIA_QUOTA_URL` and `TIP_MEDIA_QUOTA_KEY` set, a chunked upload
  asks the operator's billing service (`POST /api/media-quota/check`) before
  any bytes move and refuses with `402 media_quota_exceeded` (month's bytes
  used up), `413 file_too_large_for_plan` (single file over the plan) or
  `429 monthly_file_limit_exceeded` (new files this month, counted per TIP-ID
  type). Verified uploads are reported afterwards (`/record`), in the
  background with retries; the same `content_hash` counts once a month. The
  node's own per-type size caps still apply first. Unset, nothing changes:
  other operators are unaffected.
- The service is called fail-open: unreachable, an upload goes through unless
  a fresh answer for that TIP-ID was remembered. A remembered answer is dropped
  once its month reset or it aged past `MEDIA_QUOTA_CLIENT.LAST_KNOWN_TTL_MS`,
  so last month's zero can never refuse this month's uploads during an outage.
- Env is read in `config.mediaQuota`; timing constants live in
  `MEDIA_QUOTA_CLIENT`.

### Fixed

**Node 2.7.2: actionable error for the released extension's passkey path**
- Browser extensions up to v2.9.41 mark authors `signed: true` on the passkey
  path without attaching a co-signature, which the roster release refuses
  (`author_cosignature_missing`). The refusal stays, since the flag is a
  false claim inside the signed bytes; the message now tells the user to
  update the extension instead of quoting the raw check.

**Node 2.7.2: a retired signing key can no longer sign through a backdated transaction**
- Signing keys resolve at `tx.timestamp` so that history keeps verifying after
  a rotation or recovery. Nothing checked whether that key was still current
  when the round certified, so a node bypassing the API could commit a
  transaction signed with a rotated-away or recovered-from key by dating it
  inside the old key's window (the API path was never affected: it stamps the
  time itself and checks the active key). At commit, the key resolved for the
  signer and every cosigner must not have been retired more than
  `KEY_RETIREMENT_GRACE_MS` (6 min, mempool TTL plus a round) before the
  round's certificate time; otherwise the transaction is rejected as
  `signer_key_retired`. A key closed by `KEY_RECOVERY` gets no grace at all
  (it was lost or stolen), the grace applies only to a planned `KEY_ROTATED`.
  Honest transactions are not age-bounded: one that waited out an outage
  still commits unless its key was retired meanwhile.
  New reject rule, so gated on `KEY_RETIREMENT_ACTIVATION_MS`, pinned to the
  mainnet activation 2026-10-09 00:00:00 UTC (`TIP_KEY_RETIREMENT_ACTIVATION_MS`
  overrides it on an isolated cluster). Every node, partner nodes included,
  must run 2.7.2 before that epoch.
- Closing the loophole around that rule: a `KEY_ROTATED` could park
  `effective_at` years ahead, and a later recovery closed only the one open
  row, leaving the old key's window intact. From the same activation,
  `KEY_ROTATED` / `KEY_RECOVERY` clamp every window of the identity that is
  still open past `effective_at`, and a rotation may schedule itself at most
  `KEY_ROTATION_MAX_LEAD_MS` (24 h) ahead (`effective_at_too_far`; enforced at
  the API immediately, at commit from the activation). From the same
  activation a `KEY_ROTATED` must be signed by the active key itself
  (`signer_not_active`), closing the backdated take-over inside the grace.
- Catch-up replay (`replaySyncedTxs`) now judges each round by the BFT time of
  the anchor that committed it, the same clock the live path used, and leaves
  rounds no anchor has committed to bullshark instead of deciding them early
  without one.
- `KEY_ROTATED` / `KEY_RECOVERY` close prior key rows via the identity's key
  history instead of writing through a live full-table cursor, which failed
  on SQLite-backed nodes.

### Changed

**Node 2.7.1: organization roster activation pinned to 2026-10-07 16:50:00 UTC**
- `ORG_MEMBERS.ACTIVATION_MS` now carries the mainnet activation epoch, so a node
  needs no `TIP_ORG_MEMBERS_ACTIVATION_MS` override to agree with the fleet.

### Added

**Node 2.7.0: organization roster (`ORG_MEMBER_INVITED` / `ORG_MEMBER_ADDED` / `ORG_MEMBER_REMOVED`)**
- An organization can invite a registered personal TIP-ID onto its roster;
  the person accepts by signing their own tx that references the invite, so
  both consents are on chain and any node can list a person's open invites,
  whichever VP issued either identity. Either party ends a membership alone.
- Rows live in the new canonical `org_members` table (migration 012, in the
  state root). An invite is usable for 7 days after its tx and never takes a
  seat; the seat limit (`ORG_MEMBERS.FREE_MEMBER_LIMIT`, 1) is enforced when
  the acceptance commits, so an invite sent while a seat was free fails with
  `member_limit_reached` if the seat is gone by then. Open invites per org are
  capped at three times the seat limit. Roster changes are score-neutral.
- `GET /v1/identity/search?q=&limit=&type=`: type-ahead for the invite box, TIP-ID prefix or name substring, active personal identities by default.
- Byline read model: `GET /v1/content/:ctid` adds `publisher` (the signer) and
  `authors_resolved` (every author with name, type, tier, `member_role` from
  the signer org's roster, and `relationship`: `signer` | `member` | `listed`); `GET /v1/content?bylined=<tip_id>` lists
  posts that credit an identity without being its `author_tip_id`, and list
  rows carry `signer_tip_id`, `attribution_mode`, `publisher_name`;
  `GET /v1/identity/:id` adds `bylined_count`. The `author`/`bylined` filters
  now accept three-letter region codes.
- A member author's signed `authors[].role` is what they did for that post,
  chosen at publish time from the roster vocabulary (`412 author_role_invalid`
  otherwise); it need not match their team title, which `authors_resolved`
  reports as `member_role`. The signer's own entry and co-authors on personal
  posts keep a free `role`.
- Roster roles are a locked set (`author`, `editor`, `contributor`, `reviewer`,
  `correspondent`; labels only, no permission attached); any other value is
  `role_invalid`. `GET /v1/identity/:org/members` returns the allowed `roles`.
- API: `POST /v1/identity/:org/members/invite`, `POST /v1/identity/:member/members/accept`,
  `POST /v1/identity/:signer/members/remove`, `GET /v1/identity/:org/members`
  (`?include=removed`), `GET /v1/identity/:member/invites`,
  `GET /v1/identity/:member/memberships`; `GET /v1/identity/:id` adds
  `members {active, limit}` for organizations and `member_of` for people.
- `ORG_MEMBER_INVITE_CANCELLED`: the organization cancels an open invite or
  the invitee declines it (`POST /v1/identity/:signer/members/cancel-invite`);
  the row becomes `cancelled`, can no longer be accepted and no longer counts
  as an open invite.
- Invite replay guard: a committed invite's body signature is public, so the
  signed `invited_at` must lie within the claim window of the tx at commit
  and is stored on the row (`invited_claim`, migration 013); the same signed
  invite is refused a second time (`invite_replayed`). Invites per
  organization are capped per rolling 24 h, any status (`invite_rate_limited`),
  so invite/cancel loops cannot grow the table. An `authors[]` entry that
  claims a co-signature (`signed: true` or `key_mode: "co_signed"`) without one
  in the envelope is refused (`author_cosignature_missing`); co-signatures are
  not implemented, so the chain no longer records the false claim. The signed `accepted_at` /
  `claimed_at` of acceptances, removals and cancellations are held to the same
  window at commit, so a relayer cannot re-wrap a rejected acceptance later or
  backdate `tx.timestamp` past an invite's TTL. Open and daily invite caps
  are also counted inside a single batch, a cancel ordered before an accept of
  the same invite wins, and a revoked identity can no longer be listed as an
  author. A malformed `TIP_ORG_MEMBERS_ACTIVATION_MS` refuses to boot instead
  of silently using the default.
- Content registration: an organization may list as `authors[]` only itself
  or its active members, and an organization can appear as an author only on
  content it signs itself (nobody attributes content to another org); any
  other author is refused with `412 invalid_author`
  at the API and dropped at commit. `authors[]` is capped at
  `MAX_AUTHORS_PER_POST` (10, the spec value). The author checks (on-DAG,
  type match, roster) now also run at commit, where previously no author
  check ran at all. Nothing in the signed CNA-2.2 payload changes.
- Rollout: the three tx types and the author rules are new commit rules, so
  every node applies them only from `ORG_MEMBERS.ACTIVATION_MS`
  (`TIP_ORG_MEMBERS_ACTIVATION_MS` overrides it on an isolated cluster).
  Upgrade the whole fleet before that epoch.

### Fixed

**Node 2.6.6: gossip queued for one peer is bounded; a stalled reader is redialed**
- gossipsub keeps one outbound queue per peer and its default cap is
  unlimited. A peer that stays connected but stops reading its gossip stream
  (alive enough to answer pings and send requests) made every other node queue
  each batch, certificate and ack for it without bound, outside the V8 heap.
  On mainnet (2026-10-03) a halted partner node in that state grew every peer
  by ~90 MB/min; node 2 was killed by the kernel at 6.7 GB. The queue is now
  capped (`TIP_GOSSIP_MAX_OUTBOUND_BUFFER_BYTES`, 8 MiB), messages beyond it
  are dropped for that peer (it catches up through anti-entropy), and a peer
  over the cap for two peer-health ticks is redialed, which frees the queue.
- `/health` and `/metrics` expose off-heap memory (`external`,
  `array_buffers`), the per-peer queued bytes and the redial count, so this
  class is visible instead of hiding behind a flat `heap_used`.
- snarkjs left one worker thread per CPU, each with a WASM memory, resident
  after every dedup-proof verification; the curve is released once no proof
  call is in flight.

### Added

**Node 2.6.5: `GET /v1/identity/:tipId` returns `tip_id_type`**
- The response now carries `tip_id_type` (`personal` or `organization`), the
  value the node already enforces on every content registration's `authors[]`.
  Clients building multi-author bylines can fill each author's type from the
  lookup instead of guessing; `org_type` is null for genesis organizations, so
  it was not a usable substitute.

### Fixed

**Node 2.6.4: a node that follows the committee by fast-forwarding no longer reports itself halted**
- Fast-forwarding to a peer's round now refreshes the round-advance timestamp.
  A node whose own batches always arrive late never completed a round itself,
  so the halt detector flagged `sub_quorum` and `/ready` went 503 while its
  rounds and commits were fully in step (AZ Logics, 2026-09-30).

**Node 2.6.3: a dead joiner can no longer hold the snapshot slot; the last drifted row is corrected**
- A snapshot serve races its transfer and its final close against the stall
  timer and a one-hour deadline. Aborting a stream whose connection had already
  died did not settle the pending close, and on mainnet both peers held their
  single serve slot for two days, so a halted node had nowhere to recover from.
- Migration 011 sets the one mainnet content row whose attested value (4249)
  differs from its transaction to that value; migration 010 had rebuilt it from
  the transaction and the restarted node halted. No-op on every other network.
- The score write persists the clamped value the mirror holds.
- `scripts/check-boot-root.js` is the pre-restart gate: it rebuilds the root
  from a node's database exactly as boot does and compares it with a live peer.
  The rolling-upgrade runbook requires a MATCH before a node restarts.

**Node 2.6.2: a restarted node no longer halts and snapshot-recovers on boot**
- The pre-scan verdict is rounded to basis points where the blend is produced,
  so the transaction, memory, store, snapshot and state hash all carry one
  value. content.prescan_probability was float4 in Postgres; a blend such as
  0.37174999999999997 hashed as 3717 live and 3718 after the round-trip, and
  every restarted mainnet node diverged from the fleet. Migration 010 widens
  the column and restores each row from its verdict transaction at basis
  points, so the state root does not change and nodes roll one at a time.

**Node 2.6.1: a reconnect never snapshots state it already holds**
- The attested state root decides a reconnect sync: same root, no sync mode and
  no snapshot; a different root pulls certificates and snapshots only when the
  peers no longer hold the rounds to replay. An install aborted before any row
  landed clears its own marker; a wedged install flag times out.
- Disconnects are counted by the peer that dropped
  (tip_network_peer_disconnects_by_peer_total) next to the per-observer total.

**Node 2.6.0: a joiner behind a thin link installs, catches up and stays ready**
- Liveness belongs to the heartbeat; libp2p no longer aborts a connection on its
  own ping failures, and verdicts stand down during any bulk sync (snapshot or
  cert tail) on both ends. A peer whose pings still reach us is congested, not dead.
- The snapshot source pins the cert tail its joiner will need; the join flow
  pulls certs before snapshotting and promotes within the sync tolerance.
- Node-local cert retention floor (TIP_CERT_RETENTION_MIN_ROUNDS, 4500 rounds)
  on top of genesis gc_depth; stream negotiation and status probes sized for
  real links (TIP_STREAM_NEGOTIATION_TIMEOUT_MS, TIP_ANTI_ENTROPY_PEER_TIMEOUT_MS).
- Partner link requirement documented: 25 Mbit/s symmetric sustained minimum,
  50 recommended.

### Added

**VP Category D: Educational Institutions**
- New VP accreditation category for universities, colleges, and research
  institutes. Category D accreditation is free, consistent with the protocol's
  commitment to keeping academic and public-interest participation accessible.
- Updated across VP_ACCREDITATION.md, README.md, TIP Protocol Specification,
  and interface.

**Third Provisional Patent Filed (April 7, 2026)**
- Application Number: 64/031,648 (Confirmation: 7072, Docket: AILAB-2026-PROV-03)
- Six new claim groups (K-P) covering content normalization, dual-mode
  verification, content versioning, content scope extraction, multi-layer
  verification delivery, and extensible normalization framework

**Claim Group K: Canonical Content Normalization (CNA-1)**
- Six-step deterministic text normalization algorithm producing identical
  cryptographic hashes regardless of HTML formatting, Unicode encoding,
  whitespace handling, or typographic conventions
- Three-hash architecture: canonical hash (primary verification), exact hash
  (forensic audit), perceptual hash (near-copy detection at 90% threshold)
- CTID derivation from canonical hash ensures identical content always
  produces the same CTID across platforms

**Claim Group L: Dual-Mode Content Verification**
- Publisher Mode: domain-bound ML-DSA-65 signature with 5 HTTP headers
- Creator Mode: hash-based DAG lookup for creators on platforms they do not
  control (X.com, Facebook, YouTube). No HTTP headers needed.
- Timestamps excluded from signature payload in both modes (eliminates
  timezone and registration-to-publication gap fragility)
- New API endpoint: GET /v1/content/by-hash/:canonicalHash (19th endpoint)

**Claim Group M: Content Version Tracking**
- CONTENT_UPDATED DAG transaction type with three mutation semantics:
  CORRECTION (preserves CTID and origin code), UPDATE (permits origin code
  change), RETRACTION (marks withdrawn, -50 trust score)
- Version-chain verification: checks all versions before perceptual fallback
- CONTENT_SYNDICATED transaction type for authorized republication

**Claim Group N: Content Scope Extraction**
- Four-priority content boundary detection: (1) data-tip-content HTML
  attribute, (2) JSON-LD articleBody, (3) HTML5 semantic elements,
  (4) Readability algorithm fallback
- New HTML meta tags: tip-content-selector, tip-content-title
- New data attribute: data-tip-content="true"

**Claim Group O: Multi-Layer Verification Delivery**
- Five-layer progressive architecture: (1) publisher-rendered <tip-badge>
  web component, (2) platform-native meta tags (tip:author, tip:ctid,
  tip:origin), (3) browser extension, (4) mobile share-to verification app,
  (5) URL-based zero-install verification service

**Claim Group P: Extensible Normalization Framework**
- normalization_version field in content registration transaction
- Defined identifiers: CNA-1 (text), CNA-IMG-1 (images), CNA-VID-1 (video),
  CNA-AUD-1 (audio), CNA-MIX-1 (mixed media)
- New algorithms deployable without protocol upgrade

**Security Architecture: Key Protection Chain**
- Documented PRF-to-AES key protection chain for ML-DSA-65 private key:
  Secure Enclave ECDSA P-256 -> PRF (biometric-gated) -> SHAKE-256 ->
  AES-256 key -> AES-256-GCM encrypts ML-DSA-65 private key at rest
- ECDSA never signs content; it only gates the PRF
- Browser extension uses dual signature (Ed25519 + ML-DSA-65), both in
  software, Secure Enclave protects master seed at rest

**Trust Tier Overhaul**
- Updated trust tier ranges and names:
  850-1000 Highly Trusted (#1A8A5C), 650-849 Trusted (#2563A8),
  400-649 Verified (#C9A84C), 200-399 Caution (#C07318),
  0-199 Not Trusted (#C53030)
- New user at score 500 now lands in Verified tier (gold badge, checkmark)
  instead of the previous Review Advised tier (warning icon)
- 100-point buffer before dropping to Caution tier
- Shield icons: checkmark for >= 400, warning triangle for 200-399, X for 0-199

**Verification Result Cards**
- New rectangular verification card system for browser extension and web
  component detail panels
- Nine status types: verified (Publisher Mode), verified-syndicated,
  verified-creator, verified-corrected, verified-updated, republished (amber),
  mismatch (red), retracted (red), none (gray)
- Data-driven SVG renderer with dynamic height, score pills, origin pills,
  domain indicators, and accent-colored TIP PROTOCOL watermark

**Badge Library v8 (tip-badges repository)**
- 11 badge categories, 393+ pre-generated SVGs
- New no-score seal and registry badge variants
- React component (TipBadge) with 12 variants and live API fetch
- Web component (<tip-badge>) with Shadow DOM
- React VerificationCard component
- npm package: @theailab/tip-badges

**REST API**
- Added 19th endpoint: GET /v1/content/by-hash/:canonicalHash for Creator
  Mode hash-based content lookup

**DAG Transaction Types**
- Added: CONTENT_UPDATED (content versioning with typed mutations)
- Added: CONTENT_SYNDICATED (authorized republication across domains)

### Changed

- Browser extension moved to separate repository (tip-extension) for
  independent release cycles and Chrome Web Store compliance

---

## [2.0.0]: 2026-03-15

### Initial public release: TIP Protocol v2.0

This is the first public release of the TIP Protocol Reference Implementation.
It includes all five v2 architectural improvements over the original design.

### Added

**FIX-02: Privacy Architecture (Claim Group F)**
- Peppered SHAKE-256 deduplication hash: device-held 256-bit pepper prevents
  nation-state reidentification attacks against the public DAG
- Zero-knowledge proof of uniqueness published to DAG instead of raw hash
- Separate dedup registry service with ZK yes/no interface
- Merkle root published to DAG every 6 hours for public audit without
  exposing individual hashes

**FIX-03: Adaptive Pre-Scan Calibration (Claim Group G)**
- Creator-calibrated AI detection thresholds derived from DAG history
  (floor 0.80, ceiling 0.94: no account bypasses the scan)
- Content-type thresholds: conversational 0.82, news 0.85, creative 0.87,
  academic 0.92, legal/formal 0.93
- Flag-but-mint mechanism: content exceeding threshold is minted with PENDING
  status and enters Stage 1 adjudication automatically
- Replaces the fixed 0.85 threshold from v1 design

**FIX-05: Multi-Type Identity Revocation (Claim Group H)**
- Four distinct revocation transaction types: REVOKE_VOLUNTARY, REVOKE_VP,
  REVOKE_DECEASED, REVOKE_DEVICE
- REVOKE_VP: 90-day cascade: content registered within 90 days auto-enters
  Stage 1 adjudication
- REVOKE_DECEASED: permanent ARCHIVED status, all active jury commitments
  dissolved with no score impact
- REVOKE_DEVICE: identity preserved, score reduced -15 pending re-verification

**FIX-06: GDPR Score Visibility (Claim Group I)**
- Three score display modes: FULL_PUBLIC, TIER_ONLY (default), VERIFIED_ONLY
- TIER_ONLY is the default at registration per GDPR Article 25 data
  minimisation by design
- Zero-knowledge score threshold proof (proves score is above/below a
  threshold without revealing the number)
- GDPR Article 17 erasure: score history reset while preserving content
  provenance records on the DAG
- Four TierChip display modes: full, score, tier, dot, verified-only

**FIX-08: VP Jurisdiction Tier Classification (Claim Group J)**
- Three-tier jurisdiction classification: GREEN, AMBER, RED
- AMBER badge indicator on AI Trust ID Seal for AMBER-tier VP credentials
- RED-tier jurisdictions cannot receive VP accreditation
- Quarterly warrant canary requirement for all VPs
- VP Transparency Register (quarterly disclosure)

**Reference implementations:**
- Python node: 23 files, 6,170+ lines, 201/201 tests passing
- Node.js node: 24 files, 6,951 lines, 43/43 tests passing
- Browser extension: Manifest V3, Chrome and Firefox
- `<tip-badge>` web component
- SDK (JavaScript)
- CLI tools

**Interface v4:**
- 37 components, 3,212 lines
- 6-tab badge gallery
- 4 leadership admin pages (Command Center, Responsibility Matrix,
  VP Strategy, Genesis Ring)
- Public and admin split with auth gate

### Known Limitations (Blocking Before Production Deployment)

The following items are known stubs that MUST be replaced before deploying
with real user data. They are documented here for full transparency:

- **[BLOCKING-B1]** ML-DSA-65 implementation uses Ed25519 as a same-API
  development stand-in. Replace with @noble/post-quantum or liboqs before
  processing any real biometric data.

- **[BLOCKING-B2]** ZK proof uses a Pedersen-style commitment stub. Replace
  with snarkjs/Groth16 or arkworks before the dedup privacy guarantee is
  real.

- **[BLOCKING-B3]** Genesis root keypair (SLH-DSA-128s) must be moved to
  cold storage HSM with two-of-three custodian policy before network launch.
  The development genesis.json must be deleted and regenerated with the
  production key.

- **[BLOCKING-B4]** Default secrets (TIP_JWT_SECRET, TIP_ADMIN_API_KEY) in
  .env.example must never be used in production. Generate cryptographically
  random 256-bit values.

- **[BLOCKING-B5]** GDPR DPIA must be completed and published before any
  European deployment.

- **[BLOCKING-B6]** Data Protection Officer must be appointed before any
  European deployment.

These are not security vulnerabilities: they are documented development
stubs with clear replacement instructions. See Command Center in the admin
interface for the complete pre-launch checklist.

---

*For the full commit history, see the Git log.*
*Copyright 2026 The AI Lab Intelligence Unobscured, Inc.*
