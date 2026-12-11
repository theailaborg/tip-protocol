"""Anchoring TIP Seals on a running TIP node (Section 23.2 item 10, open question 30).

The node is local_tip_node.js: the node's own API, DAG and commit handler in
memory. The site registers its seal digest through the public
POST /v1/content/register and a verifier reads it back through
GET /v1/content/:ctid.
"""

import time

import pytest

import rfc9162
import seal_anchor as sa
import tip_agentic as ta
from test_tip_node import _start_node, post, pytestmark  # noqa: F401  (skip without Node)


@pytest.fixture(scope="module")
def node():
    proc, url = _start_node()
    try:
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


class Site:
    def __init__(self, node, n):
        self.node = node
        self.seed = bytes([200 + n]) * 32
        self.signer = ta.Signer.from_seed(self.seed)
        self.tip = f"tip://id/US-{ta.shake256(f'site-{n}-{time.time_ns()}')[:16]}"
        assert post(f"{node}/_harness/identity", {"tip_id": self.tip, "seed_hex": self.seed.hex()})["public_key"] \
            == self.signer.public_key_hex
        self.log = rfc9162.MerkleLog()

    def sign_register(self, text):
        return post(f"{self.node}/_harness/sign-content",
                    {"tip_id": self.tip, "seed_hex": self.seed.hex(), "content": text, "origin_code": "AG"})

    def seal(self, n_receipts, prev=None, at=None):
        for i in range(n_receipts):
            self.log.append(bytes.fromhex(ta.shake256(f"receipt {len(self.log)} {self.tip}")))
        return rfc9162.seal(self.signer, "log-1", self.log, at or int(time.time() * 1000) - 5000, prev)


def commit(node):
    post(f"{node}/_harness/commit", {})


def test_a_seal_anchored_on_tip_verifies_from_the_node(node):
    site = Site(node, 1)
    s1 = site.seal(5)
    a = sa.anchor_seal(node, s1, site.sign_register)
    ok, why, _ = sa.verify_anchor(node, s1, a["ctid"], site.tip)
    assert not ok and "not found" in why                 # proposed, not committed yet: no proof
    commit(node)
    ok, why, at = sa.verify_anchor(node, s1, a["ctid"], site.tip)
    assert ok, why
    assert s1["body"]["sealed_at"] <= at
    # The next day's seal extends the first and is anchored too.
    s2 = site.seal(4, prev=s1)
    proof = [p.hex() for p in site.log.consistency_proof(5, 9)]
    assert rfc9162.verify_seal_chain([s1, s2], [[], proof]) == (True, "")
    a2 = sa.anchor_seal(node, s2, site.sign_register)
    commit(node)
    assert sa.verify_anchor(node, s2, a2["ctid"], site.tip)[0]


def test_a_changed_seal_or_another_signer_does_not_verify(node):
    site, other = Site(node, 2), Site(node, 3)
    s = site.seal(3)
    a = sa.anchor_seal(node, s, site.sign_register)
    commit(node)
    forged = site.seal(1)                                  # a later, different seal of the same log
    assert sa.verify_anchor(node, forged, a["ctid"], site.tip)[1] == "the record is not this seal's digest"
    assert sa.verify_anchor(node, s, a["ctid"], other.tip)[1] == "the record is not signed by the site"
    late = site.seal(0, at=int(time.time() * 1000) + 3_600_000)   # claims a time after anchoring
    b = sa.anchor_seal(node, late, site.sign_register)
    commit(node)
    assert sa.verify_anchor(node, late, b["ctid"], site.tip)[1] == "the seal claims a time after its registration"


def test_the_same_seal_is_registered_once_and_anchoring_is_daily(node):
    site = Site(node, 4)
    s = site.seal(2)
    sa.anchor_seal(node, s, site.sign_register)
    commit(node)
    with pytest.raises(RuntimeError, match="409"):
        sa.anchor_seal(node, s, site.sign_register)
    with pytest.raises(ValueError):
        sa.seal_digest({"body": {"typ": "tip-stop/1"}})
    t = 1_800_000_000_000
    assert sa.anchor_due(None, t) and not sa.anchor_due(t, t + sa.DAY_MS - 1) and sa.anchor_due(t, t + sa.DAY_MS)


# -- Item 16 end to end on a node: agent record, live status, second device,
#    approval registered on TIP before the site acts ---------------------------

import interim_records as ir  # noqa: E402
import live_status as ls  # noqa: E402
import tip_approval as tap  # noqa: E402
from tip_node import TipNodeDirectory  # noqa: E402

HOUR = 3_600_000
RECORDS = "https://clinic.example/records/"
ORIGIN = "https://clinic.example"


class Clinic:
    """A clinic owner (root issuer) on the node, an agent under a registered
    interim agent record, the owner's live responder and second device, and
    an interim site whose directory reads status from the node itself."""

    def __init__(self, node, n, nodes=None):
        self.node = node
        self.owner = Site(node, 10 + n)                      # a TIP-ID with a key on the node
        self.agent = ta.Signer.generate()
        self.site_key = ta.Signer.generate()
        self.directory = TipNodeDirectory(nodes or [{"url": node, "operator": "operator-1"}])
        self.directory.follow(self.owner.tip)     # a person: the root issuer approves in person
        assert self.directory.sync()
        self.now = lambda: int(time.time() * 1000)
        t = self.now()
        rec = ir.agent_record(self.owner.signer, self.owner.tip, self.agent, display_name="records helper",
                              stop_uri="https://ops.example/stop", log_key_hex=ta.Signer.generate().public_key_hex,
                              not_before=t - 60_000, expires=t + 24 * HOUR)
        rctid = sa.register_digest(node, ir.digest(rec), self.owner.sign_register)["ctid"]
        commit(node)
        self.gw = ta.SiteGateway(self.site_key, "tip://id/US-site", self.directory, self.now, profile="interim")
        self.gw.store[RECORDS + "old-draft"] = b"synthetic draft"
        self.gw.held_for = {RECORDS: self.owner.tip}
        self.gw.agent_record_check = ir.subject_record_check(node, self.directory, {rctid: rec})
        self.responder = ls.Responder(ta.Signer.generate(), "operator-live", "https://live.example/o", self.now,
                                      {ORIGIN: self.site_key.public_key_hex})
        self.gw.live_check = ls.LiveCheck(self.site_key, ORIGIN, lambda uri, r: self.responder.answer(r))
        # Item 18: the approval device's record, on a stand-in ledger here;
        # test_interim_devices.py reads device records from a node.
        import interim_devices as idev
        self.device = tap.Authenticator()
        self.devices = idev.MemoryLedger()
        self.chain = idev.enroll_first_device(self.devices, self.owner.tip, self.device, self.now() - 48 * HOUR)
        self.gw.approval_desk = tap.ApprovalDesk(self.site_key, self.now, self.devices, tap.anchor_check(node))
        fields = {"profile": "interim", "issuer_epoch": 0, "max_status_age": 60, "on_status_unavailable": "refuse",
                  "subject_record": {"ctid": rctid, "digest": ir.digest(rec)},
                  "approval_policy": {"threshold": 1, "approvers": [self.owner.tip], "timeout": 300},
                  "step_up": ["delete"], "live": ls.live_field(self.responder), "max_depth": 0}
        self.mandate = ta.issue_delegation(self.owner.signer, self.owner.tip, self.agent.public_key_hex,
                                           ta.make_scope(["delete"], [RECORDS]), t - 1000, t + HOUR, issued_at=t,
                                           profile_fields=fields)
        self.responder.register(self.mandate)

    def request(self):
        return ta.make_request(self.agent, [ta.record_id(self.mandate)], "delete", RECORDS + "old-draft", self.now(),
                               base=b"synthetic draft")

    def approve(self, req, register=True, registrar=None):
        ch = self.gw.approval_desk.challenge(req)
        ap = tap.make_approval(self.owner.tip, req, ch, self.device, self.now() - 1000, self.now() + 600_000,
                               device_chain=self.chain)
        ctid = (sa.register_digest(self.node, tap.approval_digest(ap), (registrar or self.owner).sign_register)["ctid"]
                if register else None)
        return ap, ctid

    def act(self, req, ap, ctid):
        return self.gw.submit(req, [self.mandate], approval=ap, anchor_ctid=ctid)["receipt"]["body"]


def test_an_approved_delete_acts_only_after_its_registration_commits(node):
    c = Clinic(node, 1)
    req = c.request()
    ap, ctid = c.approve(req)
    r = c.act(req, ap, ctid)
    assert r["decision"] == "rejected" and r["reason"].startswith("anchor_unavailable: registration not committed")
    commit(node)
    req = c.request()
    ap, ctid = c.approve(req)
    commit(node)
    r = c.act(req, ap, ctid)
    assert r["decision"] == "committed", r["reason"]
    assert r["anchor_ctid"] == ctid and r["anchor_ledger_time"] <= c.now()
    assert r["status_seen"]["operators"] == ["operator-1"] and c.now() - r["status_seen"]["read_at"] < 30_000
    assert isinstance(r["status_seen"]["ledger_tx"], int) and r["status_seen"]["ledger_tx"] > 0
    assert r["receipt_key_id"] == ir.thumbprint(c.site_key.public_key_hex)
    # The same approval cannot be used again.
    assert "already used" in c.gw.approval_desk.check(ap, req, c.mandate, ctid)[0]


def test_a_wrong_or_missing_anchor_is_refused(node):
    c = Clinic(node, 2)
    req = c.request()
    ap, _ = c.approve(req, register=False)
    assert c.act(req, ap, None)["reason"] == "anchor_unavailable: no registration CTID was sent"
    _, other_ctid = c.approve(c.request())                 # a registration of a different approval
    commit(node)
    req = c.request()
    ap, _ = c.approve(req, register=False)
    assert c.act(req, ap, other_ctid)["reason"] == \
        "anchor_unavailable: the registration is not this record's digest"
    # Registered by someone other than the approver.
    req = c.request()
    stranger = Site(node, 30)
    ap, ctid = c.approve(req, registrar=stranger)
    commit(node)
    assert c.act(req, ap, ctid)["reason"] == \
        "anchor_unavailable: the registration is not signed by the expected TIP-ID"


def test_status_must_be_read_fresh_from_the_nodes(node):
    from test_tip_node import dead_url
    c = Clinic(node, 3)
    # Two operators named, one unreachable: status_unavailable, never degraded.
    c.directory.nodes.append({"url": dead_url(), "operator": "operator-2"})
    req = c.request()
    ap, ctid = c.approve(req)
    commit(node)
    r = c.act(req, ap, ctid)
    assert r["decision"] == "rejected" and r["reason"].startswith("status_unavailable")
    c.directory.nodes.pop()
    assert c.directory.sync()          # the site's next routine read, once the second node is gone
    req = c.request()
    ap, ctid = c.approve(req)
    commit(node)
    r = c.act(req, ap, ctid)
    assert r["decision"] == "committed", r["reason"]
    assert r["status_seen"]["operators"] == ["operator-1"]


def test_a_registration_outside_the_approvals_window_is_refused(node):
    c = Clinic(node, 4)
    t = c.now()
    check = tap.anchor_check(node)
    req = c.request()
    ch = c.gw.approval_desk.challenge(req)
    # An approval dated an hour ahead: its registration now is before its window.
    ap = tap.make_approval(c.owner.tip, req, ch, c.device, t + HOUR, t + 2 * HOUR)
    ctid = sa.register_digest(node, tap.approval_digest(ap), c.owner.sign_register)["ctid"]
    commit(node)
    assert check(ap, ctid) == (False, "the registration is outside the approval's window", None)
    old = tap.make_approval(c.owner.tip, req, ch, c.device, t - 2 * HOUR, t - HOUR)
    ctid = sa.register_digest(node, tap.approval_digest(old), c.owner.sign_register)["ctid"]
    commit(node)
    assert check(old, ctid)[0] is False


def test_the_emergency_stop_notice_is_registered_on_tip(node):
    import stop_notice as sn
    owner = Site(node, 40)
    notice = sn.emergency_stop(owner.signer, owner.tip, ["https://a.example"], int(time.time() * 1000))
    a = sa.register_digest(node, sn.registration_digest(notice), owner.sign_register)
    commit(node)
    ok, why, at = sa.read_digest_anchor(node, sn.registration_digest(notice), a["ctid"], owner.tip)
    assert ok, why
    assert notice["body"]["at"] <= at + 300_000
