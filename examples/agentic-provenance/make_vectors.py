"""Write the golden vectors for the agent records (vectors/agent-records-v1.json).

The vectors freeze the bytes that are signed: for every record type the file
holds the record, its canonical JSON, the SHAKE-256 digest that is signed and
its record id. Two independent implementations then check the same file:

    python -m pytest -q test_vectors.py           # this Python code
    node examples/agentic-provenance/verify_vectors.js   # TIP's shared/crypto.js

ML-DSA-65 signing is hedged (randomised), so a new run gives new signatures
and new nonces. The committed file is the reference; regenerate it only when
a record format changes on purpose, and say so in the commit.

    python make_vectors.py vectors/agent-records-v1.json

Synthetic data only. License: TIPCL-1.0 (see LICENSE.txt at the repository root).
"""

from __future__ import annotations

import json
import pathlib
import sys

import tip_agentic as ta

T0 = 1_800_000_000_000
HOUR = 3_600_000
PATIENTS = "https://hospital.example/patients/"
PURPOSE = "claim-preparation"

# Fixed seeds, so the public keys in the file never change. Test keys only.
SEEDS = {
    "principal": bytes(range(32)),
    "agent": bytes(range(32, 64)),
    "site": bytes(range(64, 96)),
}

# Canonical-form cases where JSON writers in different languages are known to
# differ: key order by UTF-16 code units (an emoji key sorts before U+FB00),
# control characters, U+2028, non-ASCII text, the largest safe integer.
CANONICAL_CASES = [
    {"name": "key order by UTF-16 code units",
     "value": {"b": 1, "a": 2, "ﬀ": 3, "\U0001F600": 4, "é": 5, "Z": 6}},
    {"name": "string escapes", "value": {"s": "tab\tnew\nquote\"back\\ctl\u0001del\u007f ls "}},
    {"name": "non-ASCII text kept as UTF-8", "value": {"name": "आयुष्मान ಆರೋಗ್ಯ", "city": "Anantapur"}},
    {"name": "largest safe integer and negatives", "value": {"max": 2**53 - 1, "neg": -(2**53 - 1), "zero": 0}},
    {"name": "nested arrays, null and booleans", "value": {"a": [[], [1, [2, None]], {"t": True, "f": False}]}},
]


def build() -> dict:
    now = [T0]
    signers = {k: ta.Signer.from_seed(v) for k, v in SEEDS.items()}
    principal, agent, site = signers["principal"], signers["agent"], signers["site"]
    principal_id = ta.tip_id("IN", principal.public_key_hex)
    site_id = ta.tip_id("IN", site.public_key_hex)

    directory = ta.IdentityDirectory()
    directory.register(principal_id, principal.public_key_hex)
    directory.register(site_id, site.public_key_hex)
    gw = ta.SiteGateway(site, site_id, directory, lambda: now[0])
    for p in (1, 2):
        resource = f"{PATIENTS}p{p}/summary"
        gw.store[resource] = f"synthetic summary for patient {p}".encode()
        gw.subject_of[resource] = ta.shake256(f"vector-salt|patient-{p}")

    mandate = ta.issue_delegation(
        principal, principal_id, agent.public_key_hex,
        ta.make_scope(["read"], [PATIENTS]), T0 - HOUR, T0 + HOUR,
        exposure={"id": "claims-batch-1", "purpose": PURPOSE, "max_subjects": 1})

    def read(patient: int) -> tuple[dict, dict]:
        now[0] += 1000
        req = ta.make_request(agent, [ta.record_id(mandate)], "read",
                              f"{PATIENTS}p{patient}/summary", now[0], purpose=PURPOSE)
        return req, gw.submit(req, [mandate])

    request, allowed = read(1)
    _, refused = read(2)
    assert allowed["receipt"]["body"]["decision"] == "committed"
    assert refused["receipt"]["body"]["decision"] == "rejected"

    now[0] += 1000
    stop = ta.issue_stop_all(principal, principal_id, now[0])
    resume = ta.issue_resume(principal, principal_id, now[0] + 1000)
    revocation = ta.issue_revocation(principal, principal_id, ta.record_id(mandate), now[0] + 2000)

    def entry(name: str, record: dict, key_field: str) -> dict:
        canonical = ta.canonical_json(record["body"])
        return {"name": name, "type": record["body"]["type"], "key_field": key_field,
                "record": record, "canonical": canonical,
                "digest": ta.shake256(canonical), "record_id": ta.record_id(record)}

    records = [
        entry("Mandate with a shared limit on distinct people", mandate, "issuer_key"),
        entry("Agent request", request, "agent_key"),
        entry("Receipt, committed", allowed["receipt"], "site_key"),
        entry("Receipt, refused by the shared limit", refused["receipt"], "site_key"),
        entry("Checkpoint after the committed receipt", allowed["checkpoint"], "site_key"),
        entry("Checkpoint after the refused receipt", refused["checkpoint"], "site_key"),
        entry("Stop All", stop, "issuer_key"),
        entry("Resume", resume, "issuer_key"),
        entry("Mandate revocation", revocation, "issuer_key"),
    ]

    merkle = [
        {"name": "committed receipt is in the log at its checkpoint",
         "leaf": ta.record_id(allowed["receipt"]), "proof": allowed["proof"],
         "root": allowed["checkpoint"]["body"]["root"]},
        {"name": "refused receipt is in the log too",
         "leaf": ta.record_id(refused["receipt"]), "proof": refused["proof"],
         "root": refused["checkpoint"]["body"]["root"]},
    ]

    receipt = allowed["receipt"]
    negative = [
        {"name": "one changed character in a signed field",
         "key_field": "site_key",
         "record": {"body": {**receipt["body"], "decision": "committeD"}, "sig": receipt["sig"]}},
        {"name": "algorithm label swapped inside the body",
         "key_field": "site_key",
         "record": {"body": {**receipt["body"], "sig_alg": "SLH-DSA-SHA2-128s"}, "sig": receipt["sig"]}},
        {"name": "signature from a different key",
         "key_field": "agent_key",
         "record": {"body": request["body"], "sig": receipt["sig"]}},
    ]

    return {
        "schema": ta.SCHEMA,
        "about": ("Golden vectors for the agent records of examples/agentic-provenance. "
                  "Signed message = UTF-8 hex string of SHAKE-256(canonical JSON of body), "
                  "signature = ML-DSA-65 (FIPS 204). Synthetic data and test keys only."),
        "sig_alg": ta.SIG_ALG,
        "hash_alg": ta.HASH_ALG,
        "public_keys": {k: s.public_key_hex for k, s in signers.items()},
        "canonical_cases": [{**c, "canonical": ta.canonical_json(c["value"])} for c in CANONICAL_CASES],
        "records": records,
        "merkle": merkle,
        "negative": negative,
    }


def main() -> None:
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "vectors/agent-records-v1.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print("wrote", out)


if __name__ == "__main__":
    main()
