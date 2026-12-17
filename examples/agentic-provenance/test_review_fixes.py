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
    assert w.directory.publish_revocation(back_dated, w.now, [w.root, w.child]) is not None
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
    req = w.edit(signer=w.rogue)  # not authorized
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


# --- Revocation registry: known issuers only, capped (review of #407, fix 3) --

def test_revocation_from_an_unregistered_tip_id_is_refused(w):
    stranger = ta.Signer.generate()
    rv = ta.issue_revocation(stranger, ta.tip_id("IN", stranger.public_key_hex), w.root_id, T0)
    assert w.directory.publish_revocation(rv, T0) is None


def test_revocation_signed_with_a_key_other_than_the_registered_one_is_refused(w):
    other = ta.Signer.generate()
    rv = ta.issue_revocation(other, w.principal_id, w.root_id, T0)
    assert w.directory.publish_revocation(rv, T0) is None


def test_agent_revocation_needs_a_delegation_from_a_registered_tip_id(w):
    loose = ta.Signer.generate()
    rv = ta.issue_revocation(loose, ta.agent_id(loose.public_key_hex), w.child_id, T0)
    assert w.directory.publish_revocation(rv, T0) is None
    assert w.directory.publish_revocation(rv, T0, [w.root, w.child]) is None  # not its delegation
    # A fresh key cannot vouch for itself with a Mandate it signed itself.
    self_made = ta.issue_delegation(loose, ta.agent_id(loose.public_key_hex), loose.public_key_hex,
        ta.make_scope(["edit"], [DOCS]), T0, T0 + 1000)
    assert w.directory.publish_revocation(rv, T0, [self_made]) is None
    own = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0)
    assert w.directory.publish_revocation(own, T0) is None
    assert w.directory.publish_revocation(own, T0, [w.child]) is None  # no link to a TIP-ID
    assert w.directory.publish_revocation(own, T0, [w.root, w.child]) is not None


def test_agent_name_must_match_its_key(w):
    rv = ta.issue_revocation(w.agent, "tip-agent:0000000000000000", w.child_id, T0)
    assert w.directory.publish_revocation(rv, T0, [w.root, w.child]) is None


def test_one_issuer_cannot_fill_the_registry(w, monkeypatch):
    monkeypatch.setattr(ta, "MAX_REVOCATIONS_PER_ISSUER", 3)
    accepted = [w.directory.publish_revocation(
        ta.issue_revocation(w.principal, w.principal_id, f"{i:064x}", T0), T0) for i in range(5)]
    assert sum(r is not None for r in accepted) == 3
    other = ta.issue_revocation(w.impostor, w.impostor_id, "f" * 64, T0)
    assert w.directory.publish_revocation(other, T0) is not None  # the cap is per issuer


def test_oversized_revocation_is_refused(w, monkeypatch):
    rv = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0)
    monkeypatch.setattr(ta, "MAX_REVOCATION_BYTES", len(ta.canonical_json(rv).encode()) - 1)
    assert w.directory.publish_revocation(rv, T0) is None


def test_republishing_an_accepted_revocation_does_not_count_again(w, monkeypatch):
    monkeypatch.setattr(ta, "MAX_REVOCATIONS_PER_ISSUER", 1)
    rv = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0)
    assert w.directory.publish_revocation(rv, T0) is not None
    assert w.directory.publish_revocation(rv, T0 + 1) == ta.record_id(rv)


# --- Dated key history for every TIP-ID (review of #407, fix 4) --------------

def test_a_key_change_is_dated_and_never_replaces_in_place(w):
    first = w.principal.public_key_hex
    new = ta.Signer.generate()
    with pytest.raises(ValueError):
        w.directory.register(w.principal_id, new.public_key_hex)  # no time given
    w.directory.register(w.principal_id, new.public_key_hex, valid_from=T0 + 1000)
    history = w.directory.key_history(w.principal_id)
    assert [(r["key"], r["from"], r["until"]) for r in history] == [
        (first, 0, T0 + 1000), (new.public_key_hex, T0 + 1000, None)]
    assert w.directory.key_valid_at(w.principal_id, first, T0 + 999) is True
    assert w.directory.key_valid_at(w.principal_id, first, T0 + 1000) is False
    assert w.directory.key_valid_at(w.principal_id, new.public_key_hex, T0 + 999) is False
    with pytest.raises(ValueError):
        w.directory.register(w.principal_id, ta.Signer.generate().public_key_hex, valid_from=T0 + 1000)


def _person(w):
    person = ta.Signer.generate()
    pid = ta.tip_id("IN", person.public_key_hex)
    w.directory.register(pid, person.public_key_hex, role="person")
    return person, pid


def test_an_approval_signed_before_a_key_change_still_verifies(w):
    person, pid = _person(w)
    req = w.edit()
    approval = ta.issue_approval(person, pid, req, T0, T0 + 5000)
    w.directory.register(pid, ta.Signer.generate().public_key_hex, valid_from=T0 + 100)
    assert ta.check_approval(approval, req, [], w.directory, T0 + 50).status == ta.VALID


def test_an_approval_signed_with_the_old_key_after_the_change_is_refused(w):
    person, pid = _person(w)
    w.directory.register(pid, ta.Signer.generate().public_key_hex, valid_from=T0 - 100)
    req = w.edit()
    approval = ta.issue_approval(person, pid, req, T0, T0 + 5000)
    verdict = ta.check_approval(approval, req, [], w.directory, T0 + 50)
    assert verdict.status == ta.INVALID and "in effect" in verdict.reason


def test_a_retired_key_cannot_back_date_an_approval_into_its_old_period(w):
    person, pid = _person(w)
    w.directory.register(pid, ta.Signer.generate().public_key_hex, valid_from=T0)
    req = w.edit()
    approval = ta.issue_approval(person, pid, req, T0 - 50, T0 + 5000)  # claims the old key's time
    verdict = ta.check_approval(approval, req, [], w.directory, T0 + 50)
    assert verdict.status == ta.INVALID and "in effect" in verdict.reason


def test_a_retired_key_cannot_publish_a_stop(w):
    w.directory.register(w.principal_id, ta.Signer.generate().public_key_hex, valid_from=T0)
    stop = ta.issue_stop_all(w.principal, w.principal_id, T0 + 10)
    assert w.directory.publish_stop(stop, T0 + 10) is None


def test_a_retired_key_cannot_publish_a_revocation(w):
    w.directory.register(w.principal_id, ta.Signer.generate().public_key_hex, valid_from=T0)
    rv = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0 + 10)
    assert w.directory.publish_revocation(rv, T0 + 10) is None


def test_actions_taken_before_a_key_change_still_verify_after_it(w):
    req = w.edit()
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "committed"
    w.directory.register(w.principal_id, ta.Signer.generate().public_key_hex, valid_from=T0 + 100)
    w.now = T0 + 200
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID
    # New actions under the Mandate signed with the retired key stop.
    assert w.submit(w.edit())["receipt"]["body"]["decision"] == "rejected"


# --- Proof Mandates for an agent's revocation must still be in force ---------

def test_agent_revocation_refused_when_its_proof_mandate_has_expired(w):
    own = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0 + HOUR)
    # The root and child Mandates run from T0 - HOUR to T0 + HOUR.
    assert w.directory.publish_revocation(own, T0 + HOUR, [w.root, w.child]) is None
    assert w.directory.publish_revocation(own, T0 + HOUR - 1, [w.root, w.child]) is not None


def test_agent_revocation_refused_before_its_proof_mandate_starts(w):
    own = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0 - 2 * HOUR)
    assert w.directory.publish_revocation(own, T0 - 2 * HOUR, [w.root, w.child]) is None


def test_agent_revocation_refused_when_its_proof_mandate_was_revoked(w):
    cut = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0 - 10)
    assert w.directory.publish_revocation(cut, T0 - 10) is not None
    own = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0)
    assert w.directory.publish_revocation(own, T0, [w.root, w.child]) is None


def test_revocation_of_the_proof_takes_effect_from_its_own_time(w):
    cut = ta.issue_revocation(w.principal, w.principal_id, w.root_id, T0 + 100)
    assert w.directory.publish_revocation(cut, T0 + 100) is not None
    before = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0)
    assert w.directory.publish_revocation(before, T0, [w.root, w.child]) is not None
    after = ta.issue_revocation(w.agent, w.agent_id, "a" * 64, T0 + 200)
    assert w.directory.publish_revocation(after, T0 + 200, [w.root, w.child]) is None


def test_agent_revocation_refused_after_the_principal_stops_all(w):
    stop = ta.issue_stop_all(w.principal, w.principal_id, T0 - 10)
    assert w.directory.publish_stop(stop, T0 - 10) is not None
    own = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0)
    assert w.directory.publish_revocation(own, T0, [w.root, w.child]) is None


def test_a_revocation_from_a_stranger_does_not_end_the_proof(w):
    stranger = ta.issue_revocation(w.impostor, w.impostor_id, w.root_id, T0 - 10)
    assert w.directory.publish_revocation(stranger, T0 - 10) is not None
    own = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0)
    assert w.directory.publish_revocation(own, T0, [w.root, w.child]) is not None


def test_agent_revocation_refused_when_the_principal_tip_id_is_revoked(w, monkeypatch):
    monkeypatch.setattr(w.directory, "identity_revoked_at",
                        lambda identity: T0 - 10 if identity == w.principal_id else None)
    own = ta.issue_revocation(w.agent, w.agent_id, w.child_id, T0)
    assert w.directory.publish_revocation(own, T0, [w.root, w.child]) is None
