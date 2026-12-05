# How the agent records line up with current standards

A map from this example to the agent security standards and regulations
people are using in 2026. It says what each record already gives, and where
the gap is. Nothing here is a certification or a legal opinion.

## Agent security risks: OWASP Top 10 for Agentic Applications (2026)

| Risk | What this example gives | What it does not do |
|---|---|---|
| ASI02 Tool Misuse and Exploitation | Every action is checked against a signed Mandate: allowed actions, resource prefixes and a stated purpose. Limits shared across agents and sites stop agents that each stay inside their own permission from crossing a total together. Every attempt, allowed or refused, leaves a signed receipt. | It does not judge whether an allowed action was wise. |
| ASI03 Identity and Privilege Abuse | An agent key acts only through a chain of Mandates rooted in a principal's TIP-ID, read from TIP nodes with key history and revocations. Sub-Mandates can only narrow. A key counts only from its start time, and Mandates cannot be back-dated past a key change. | Under the interim profile, agents are named by interim agent records registered on TIP (Section 23.2 item 8); ledger agent records wait for TIP's agent transactions. |
| ASI07 Insecure Inter-Agent Communication | Requests are signed, name the receiving site (`audience`) and carry a nonce, so they cannot be replayed elsewhere. Work built on another agent's output names that output's receipt (`inputs`). | No transport security of its own; it relies on the channel. |
| ASI08 Cascading Failures | Shared limits hold across sites even during outages, through leases. When TIP nodes cannot be read, only declared safe actions continue, marked degraded. | It does not stop a failure inside an agent. |
| ASI10 Rogue Agents | A principal's signed Stop All halts every agent at every site and cannot be back-dated; revocation stops a Mandate. The verifier marks any action a site committed during a Stop All as invalid. | It does not detect a rogue agent from its behaviour. |
| ASI01 Agent Goal Hijack | Out of scope. A hijacked agent is still bound by its Mandates and limits, and its attempts are recorded. | No prompt or goal inspection. |

## Agent identity and audit: IETF work in progress

| Draft | How this example relates |
|---|---|
| `draft-ietf-wimse-aims` (AI agent authentication and authorization, WIMSE working group) | AIMS identifies agents with workload identifiers and uses OAuth for authorization. Here an agent is identified by its key and authorised by Mandates rooted in a TIP-ID. The two could meet: an agent's identifier carried as a WIMSE identifier, with the Mandate chain as its authority. Not implemented. |
| `draft-kuehlewind-audit-architecture` (agent auditing architecture, individual draft) | It links intent, delegation, authorization and execution in audit records, with optional transparency logging in the style of SCITT. Here the request is the intent, the Mandate chain the delegation, the receipt the decision and its effect, and the signed checkpoint the log. Seals now follow RFC 9162 with consistency proofs and their digests are registered on TIP daily (`seal_anchor.py`); the remaining gap is witnessing by parties other than the site. |

## Post-quantum cryptography

Signatures use ML-DSA-65 (FIPS 204), stored content is sealed with ML-KEM-768
(FIPS 203), HKDF and AES-256-GCM, and hashes are SHAKE-256 (FIPS 202), the
same algorithms as TIP. The algorithm labels are inside every signed body, so
a later move to other parameter sets or algorithms (for example SLH-DSA for
long-lived root keys) adds an entry and leaves old records verifiable.

## Regulation (what the records can support)

| Rule | What the records can support |
|---|---|
| EU AI Act, record keeping and human oversight | Signed receipts for every attempt and a log anyone can check; Stop All and separately signed human approval for chosen actions. |
| India, Digital Personal Data Protection Act 2023 | A purpose on every Mandate and request; caps on how many people's records agents may touch together; record paths replaced by peppered references; retention profiles by country. |
| United States, HIPAA | A cap on distinct patients per purpose in the spirit of "minimum necessary"; signed receipts as an audit trail of access. |

Whether a deployment meets any of these depends on the whole system, its
policies and the people running it.
