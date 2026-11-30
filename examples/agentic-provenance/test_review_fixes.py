"""Regression tests for weaknesses found in an independent review.

Each test reproduces an attack that succeeded against the earlier code and
checks that it now fails closed. All data is synthetic.
"""

import tip_agentic as ta
from test_tip_agentic import DOCS, HOUR, PLAN, T0, World, decision  # noqa: F401
import pytest


@pytest.fixture
def w() -> World:
    return World()


# --- Revocation comes from the trusted registry, not the presenter ----------

def test_agent_cannot_escape_a_published_revocation_by_omitting_it(w):
    rv = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0 - 10)
    assert w.directory.publish_revocation(rv, T0 - 10) is not None
    d, reason = decision(w.submit(w.edit()))  # the revocation is not presented
    assert d == "rejected" and "revoked" in reason


def test_verifier_catches_a_site_that_ignores_the_registry(w):
    rv = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0 - 10)
    w.directory.publish_revocation(rv, T0 - 10)
    # A dishonest site checks against its own directory without the revocation.
    blind = ta.IdentityDirectory()
    for identity in (w.principal_id, w.impostor_id, w.site_id):
        blind.register(identity, w.directory.key_for(identity))
    rogue_site = ta.SiteGateway(w.site_key, w.site_id, blind, lambda: w.now)
    rogue_site.store[PLAN] = b"balance=0"
    req = w.edit(base=b"balance=0")
    out = rogue_site.submit(req, [w.root, w.child], (), b"balance=+100")
    assert decision(out)[0] == "committed"
    v = ta.verify_evidence(w.bundle(req, out), w.directory)  # bundle omits the revocation
    assert v.status == ta.INVALID and "revoked" in v.reasons[0]


def test_back_dated_revocation_cannot_rewrite_history(w):
    req = w.edit()
    out = w.submit(req)
    assert decision(out)[0] == "committed"
    # Later, the intermediate agent signs a revocation dated ten hours earlier.
    w.now = T0 + 1000
    back_dated = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0 - 10 * HOUR)
    w.directory.publish_revocation(back_dated, w.now)
    v = ta.verify_evidence(w.bundle(req, out, revocations=[back_dated]), w.directory)
    assert v.status == ta.VALID, v.reasons
    # It still stops new actions from the moment it was published.
    d, reason = decision(w.submit(w.edit()))
    assert d == "rejected" and f"revoked at {T0 + 1000}" in reason


def test_revocation_first_publication_time_is_kept(w):
    rv = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0 - 10)
    w.directory.publish_revocation(rv, T0 + 500)
    w.directory.publish_revocation(rv, T0 - 10_000)  # republishing cannot move it earlier
    assert w.directory.revocation_published_at(ta.record_id(rv)) == T0 + 500


# --- Inclusion proofs are bound to the receipt's log position ---------------

def _resign_receipt(w, outcome, **changes):
    body = {k: v for k, v in outcome["receipt"]["body"].items() if k not in ("sig_alg", "hash_alg")}
    body.update(changes)
    return w.site_key.sign_body(body)


def _rebuild(w, receipts, index, fake):
    ids = list(w.gw.log)
    ids[index] = ta.record_id(fake)
    log = ta.IncrementalMerkleLog(ids)
    checkpoint = w.site_key.sign_body({
        "schema": ta.SCHEMA, "type": "checkpoint", "site": w.site_id,
        "site_key": w.site_key.public_key_hex, "size": len(ids), "root": log.root, "at": w.now,
    })
    return {"receipt": fake, "proof": log.proof(index), "checkpoint": checkpoint}


def test_receipt_cannot_claim_a_different_log_index(w):
    outs = []
    for i in range(4):
        r = w.edit(resource=DOCS + f"n{i}", action="create", content=str(i).encode(), base=None)
        outs.append((r, w.gw.submit(r, [w.root], (), str(i).encode())))
    req, out = outs[3]
    fake = _resign_receipt(w, out, chain=[w.root_id], log_index=0)
    bundle = ta.evidence_bundle(req, _rebuild(w, outs, 3, fake), [w.root])
    v = ta.verify_evidence(bundle, w.directory)
    assert v.status == ta.INVALID and "stated index" in v.reasons[0]


def test_proof_shape_matches_tip_construction_for_every_position():
    for size in range(1, 70):
        items = [f"r{i}" for i in range(size)]
        log = ta.IncrementalMerkleLog(items)
        for i in range(size):
            assert ta.verify_merkle_proof_at(items[i], log.proof(i), log.root, i, size)
            if size > 1:
                other = (i + 1) % size
                assert not ta.verify_merkle_proof_at(items[i], log.proof(i), log.root, other, size) \
                    or ta._proof_sides(i, size) == ta._proof_sides(other, size)


# --- Malformed input and unknown labels fail closed --------------------------

@pytest.mark.parametrize("body", [1.5, [1], "text", None])
def test_malformed_request_gets_a_signed_refusal(w, body):
    out = w.gw.submit({"body": body, "sig": "00"}, [], (), None)
    assert decision(out) == ("rejected", "request signature invalid")
    assert ta.verify_body(out["receipt"]["body"], out["receipt"]["sig"], w.site_key.public_key_hex)


def test_verifier_rejects_unknown_decision_labels(w):
    req = w.edit(signer=w.rogue)  # not authorised
    out = w.submit(req)
    assert decision(out)[0] == "rejected"
    fake = _resign_receipt(w, out, decision="COMMITTED")
    bundle = w.bundle(req, _rebuild(w, [(req, out)], 0, fake))
    v = ta.verify_evidence(bundle, w.directory)
    assert v.status == ta.INVALID and "unknown decision" in v.reasons[0]


# --- Requests name their receiving site --------------------------------------

def test_request_addressed_to_one_site_is_refused_at_another(w):
    other = ta.Signer.generate()
    other_id = ta.tip_id("IN", other.public_key_hex)
    w.directory.register(other_id, other.public_key_hex)
    second = ta.SiteGateway(other, other_id, w.directory, lambda: w.now)
    second.store[PLAN] = b"balance=0"
    req = w.edit(audience=w.site_id)
    assert decision(second.submit(req, [w.root, w.child], (), b"balance=+100")) == (
        "rejected", "request is addressed to a different site")
    out = w.submit(req)
    assert decision(out)[0] == "committed"
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID


def test_site_can_require_an_audience(w):
    strict = ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, require_audience=True)
    strict.store[PLAN] = b"balance=0"
    d, reason = decision(strict.submit(w.edit(), [w.root, w.child], (), b"balance=+100"))
    assert d == "rejected" and "audience" in reason
    assert decision(strict.submit(w.edit(audience=w.site_id), [w.root, w.child], (), b"balance=+100"))[0] == "committed"


# --- Resource paths cannot escape a scope -------------------------------------

@pytest.mark.parametrize("resource", [
    DOCS + "pricing/../../admin/key",
    DOCS + "pricing/%2e%2e/admin",
    DOCS + "pricing/./plan.txt",
    DOCS + "pricing\\..\\admin",
])
def test_dot_segments_and_encodings_do_not_match_a_scope(w, resource):
    w.gw.store[resource] = b"x"
    d, reason = decision(w.submit(w.edit(resource=resource)))
    assert d == "rejected" and "outside the delegated scope" in reason


# --- The replay set does not grow without bound --------------------------------

def test_replay_keys_are_pruned_after_the_skew_window(w):
    for _ in range(5):
        w.submit(w.edit(signer=ta.Signer.generate()))
    assert len(w.gw._seen) == 5
    w.now = T0 + 3 * w.gw.max_skew_ms
    w.submit(w.edit())
    assert len(w.gw._seen) == 1
