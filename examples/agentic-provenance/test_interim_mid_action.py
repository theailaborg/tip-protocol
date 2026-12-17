"""Authority that changes in the middle of a request, and retries after a
refusal before the final step (TIP for AI Agents 1.12, interim profile).

A site reads TIP-ID status as part of a request (items 4 and 6). That read
can be the moment it learns of a revocation, a key change, a suspension or a
disputed status, so authority is decided again on what it learned. A TIP
Approval is tied to its challenge, which locks the action, not to the signed
request: after a refusal before the final step, a retry with a fresh nonce
and signature can use the same unused, unexpired approval. Synthetic data only.
"""
import pytest

import tip_agentic as ta
import tip_approval as tap
from test_interim_profile import Clinic, DOCS, HOUR, MIN, decided, delete_request


class SyncingDirectory(ta.IdentityDirectory):
    """An in-memory directory with a status read, like TipNodeDirectory.
    Changes queued in `on_next_sync` arrive with the next read."""

    def attach(self, clock):
        self.clock = clock
        self.last_sync_at = None
        self.last_sync_error = None
        self.last_ledger_tx = "synthetic-tx"
        self.last_sync_operators = ["operator-1", "operator-2"]
        self.on_next_sync = []
        self.inactive = set()
        self.disputes = {}
        return self

    def sync(self):
        for change in self.on_next_sync:
            change()
        self.on_next_sync = []
        self.last_sync_at = self.clock()
        return True

    def identity_inactive(self, tip_identity):
        return tip_identity in self.inactive

    def disputed(self, tip_identity):
        return self.disputes.get(tip_identity, [])

    def dissent(self):
        return [d for ds in self.disputes.values() for d in ds]


@pytest.fixture
def c():
    clinic = Clinic()
    clinic.directory.__class__ = SyncingDirectory
    clinic.directory.attach(lambda: clinic.now)
    return clinic


def edit_mandate(c):
    m = c.mandate(["edit"])
    c.responder.register(m)
    return m


# --- Authority changing in the middle of a request ---------------------------

def test_unchanged_authority_still_goes_through(c):
    m = edit_mandate(c)
    assert decided(c.act([m], "edit")[1])[0] == "committed"


def test_a_revocation_learned_in_the_status_read_stops_this_request(c):
    m = edit_mandate(c)
    c.directory.on_next_sync.append(lambda: c.directory.publish_revocation(
        ta.issue_revocation(c.owner, c.owner_id, ta.record_id(m), c.now), c.now))
    d, why = decided(c.act([m], "edit")[1])
    assert d == "rejected" and "revoked" in why
    assert c.gw.store[DOCS + "note-1"] == b"synthetic note 1"


def test_a_key_change_learned_in_the_status_read_stops_this_request(c):
    m = edit_mandate(c)
    new_key = ta.Signer.generate()
    c.directory.on_next_sync.append(lambda: c.directory.register(c.owner_id, new_key.public_key_hex,
                                                                 valid_from=c.now))
    d, why = decided(c.act([m], "edit")[1])
    assert d == "rejected" and "not signed by the key registered" in why


def test_a_suspension_learned_in_the_status_read_stops_this_request(c):
    m = edit_mandate(c)
    c.directory.on_next_sync.append(lambda: c.directory.inactive.add(c.owner_id))
    d, why = decided(c.act([m], "edit")[1])
    assert d == "rejected" and why.startswith("issuer_inactive")


def test_a_dispute_learned_in_the_status_read_stops_this_request(c):
    m = edit_mandate(c)
    note = {"node": "node-b", "kind": "revocation", "about": c.owner_id}
    c.directory.on_next_sync.append(lambda: c.directory.disputes.update({c.owner_id: [note]}))
    out = c.act([m], "edit")[1]
    d, why = decided(out)
    assert d == "rejected" and why.startswith("status_unavailable")
    assert out["receipt"]["body"]["status_seen"]["dissent"] == [note]


# --- Retries: the approval is tied to its challenge --------------------------

def delete_setup(c):
    m = c.mandate(["delete"])
    c.responder.register(m)
    return m


def resend(c, m, resource=DOCS + "note-1", idempotency_key=None):
    """The agent signs the same action again, with a fresh nonce."""
    c.now += 1000
    return ta.make_request(c.agent, [ta.record_id(m)], "delete", resource, c.now,
                           base=c.gw.store.get(resource, b""), idempotency_key=idempotency_key)


def test_retry_after_the_approval_registration_commits_uses_the_same_approval(c):
    m = delete_setup(c)
    req = delete_request(c, m)
    ap, ctid = c.approve(req, register=False)
    d, why = decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])
    assert d == "rejected" and why.startswith("anchor_unavailable")
    assert DOCS + "note-1" in c.gw.store                       # nothing was done
    c.ledger[ctid] = (tap.approval_digest(ap), ap["approver"])  # the registration commits
    retry = resend(c, m)
    assert retry["body"]["nonce"] != req["body"]["nonce"]
    assert decided(c.act([m], "delete", request=retry, approval=ap, anchor_ctid=ctid)[1])[0] == "committed"
    assert DOCS + "note-1" not in c.gw.store
    # Used once: a third attempt with the same approval is refused.
    c.gw.store[DOCS + "note-1"] = b"synthetic note 1"
    again = resend(c, m)
    assert "already used" in decided(c.act([m], "delete", request=again, approval=ap, anchor_ctid=ctid)[1])[1]


def test_retry_after_the_live_responder_recovers_uses_the_same_approval(c):
    m = delete_setup(c)
    req = delete_request(c, m)
    ap, ctid = c.approve(req)
    working = c.gw.live_check.check
    c.gw.live_check.check = lambda *a, **k: "live_stale: the owner's live responder did not answer"
    d, why = decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])
    assert d == "rejected" and why.startswith("live_stale")
    assert DOCS + "note-1" in c.gw.store
    c.gw.live_check.check = working
    retry = resend(c, m)
    assert decided(c.act([m], "delete", request=retry, approval=ap, anchor_ctid=ctid)[1])[0] == "committed"


def test_retry_after_the_challenge_expired_needs_a_new_approval(c):
    m = delete_setup(c)
    req = delete_request(c, m)
    ap, ctid = c.approve(req, register=False)
    assert decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])[1].startswith("anchor_unavailable")
    c.ledger[ctid] = (tap.approval_digest(ap), ap["approver"])
    c.now += tap.CHALLENGE_TTL_MS
    retry = resend(c, m)
    assert "expired" in decided(c.act([m], "delete", request=retry, approval=ap, anchor_ctid=ctid)[1])[1]


def test_retry_for_a_different_action_cannot_use_the_approval(c):
    m = delete_setup(c)
    req = delete_request(c, m)
    ap, ctid = c.approve(req, register=False)
    c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)
    c.ledger[ctid] = (tap.approval_digest(ap), ap["approver"])
    other = resend(c, m, DOCS + "note-2")
    assert "another action" in decided(c.act([m], "delete", request=other, approval=ap, anchor_ctid=ctid)[1])[1]
    assert DOCS + "note-2" in c.gw.store


def test_device_withdrawn_while_the_registration_completes_stops_the_retry(c):
    m = delete_setup(c)
    req = delete_request(c, m)
    ap, ctid = c.approve(req, register=False)
    c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)
    c.devices.retractions.add(c.chain[0]["ctid"])             # the owner withdraws the device
    c.ledger[ctid] = (tap.approval_digest(ap), ap["approver"])
    retry = resend(c, m)
    d, why = decided(c.act([m], "delete", request=retry, approval=ap, anchor_ctid=ctid)[1])
    assert d == "rejected" and why.startswith("device_not_usable")
    assert DOCS + "note-1" in c.gw.store


def test_agent_record_withdrawn_while_the_registration_completes_stops_the_retry(c):
    m = delete_setup(c)
    req = delete_request(c, m)
    ap, ctid = c.approve(req, register=False)
    c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)
    c.gw.agent_record_check = lambda sr, key, now: "record_withdrawn: the interim agent record was withdrawn"
    c.ledger[ctid] = (tap.approval_digest(ap), ap["approver"])
    retry = resend(c, m)
    d, why = decided(c.act([m], "delete", request=retry, approval=ap, anchor_ctid=ctid)[1])
    assert d == "rejected" and why.startswith("record_withdrawn")
    assert DOCS + "note-1" in c.gw.store


# --- Idempotency: a retry after success gets a repeat Receipt -----------------

def test_retry_once_the_action_went_through_gets_a_repeat_receipt(c):
    m = delete_setup(c)
    req = resend(c, m, idempotency_key="pay-city-power-dec")
    ap, ctid = c.approve(req)
    first = c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1]
    assert decided(first)[0] == "committed"
    receipts = len(c.gw.receipts)
    c.gw.store[DOCS + "note-1"] = b"synthetic note 1"           # if it ran again, this would go
    retry = resend(c, m, idempotency_key="pay-city-power-dec")
    repeat = c.act([m], "delete", request=retry, approval=ap, anchor_ctid=ctid)[1]
    assert repeat == first                                       # the same signed Receipt
    assert len(c.gw.receipts) == receipts and DOCS + "note-1" in c.gw.store


def test_an_idempotency_key_cannot_be_reused_for_another_action(c):
    m = delete_setup(c)
    req = resend(c, m, idempotency_key="k-1")
    ap, ctid = c.approve(req)
    assert decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])[0] == "committed"
    other = resend(c, m, DOCS + "note-2", idempotency_key="k-1")
    d, why = decided(c.act([m], "delete", request=other)[1])
    assert d == "rejected" and "already used for another action" in why
