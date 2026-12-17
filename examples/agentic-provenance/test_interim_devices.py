"""Approval devices, TIP for AI Agents 1.12 (Section 23.2 item 18): interim
device records, their endorsements, the 24-hour wait, synced credentials,
retraction and the device chain an approval carries. The first part uses a
stand-in ledger at a fixed time; the last part reads records from a running
TIP node. Synthetic data only."""

import time

import pytest

import interim_devices as idev
import seal_anchor as sa
import tip_agentic as ta
import tip_approval as tap
from test_seal_anchor import Site, commit, node  # noqa: F401  (module fixture)
from test_tip_node import get, node_b, post, pytestmark  # noqa: F401
from tip_node import TipNodeDirectory

T0 = 1_800_000_000_000
MIN, HOUR, DAY = 60_000, 3_600_000, 86_400_000
OWNER = "tip://id/IN-owner-device-tests"
CH = bytes(range(32))


class Owner:
    """An owner with a first device recorded at T0 on a stand-in ledger."""

    def __init__(self, at=T0):
        self.ledger = idev.MemoryLedger()
        self.vp = ta.Signer.generate()
        self.phone = tap.Authenticator()
        self.chain = idev.enroll_first_device(self.ledger, OWNER, self.phone, at, vp_signer=self.vp)

    def check(self, chain=None, at=T0 + DAY + MIN, device=None, challenge=CH, **kw):
        device = device or self.phone
        return idev.check_chain(chain if chain is not None else self.chain, OWNER, at, self.ledger,
                                assertion=device.assert_(challenge), challenge=challenge, **kw)

    def add(self, endorser, new, endorser_chain, registered_at, cls="roaming", not_before=None):
        nb = registered_at if not_before is None else not_before
        head = endorser_chain[0]
        body = idev.device_body(OWNER, new, cls, label="key", not_before=nb, expires=nb + 30 * DAY,
                                endorsed_by=idev.link(head["record"], head["ctid"]))
        rec = idev.later_device(endorser, body)
        return [idev.chain_entry(rec, self.ledger.register(rec, OWNER, registered_at))] + endorser_chain


def test_a_cose_key_round_trips():
    d = tap.Authenticator()
    cose = idev.cose_key(d.public_key_pem)
    assert cose.startswith("a5010203262001")                      # {1: 2, 3: -7, -1: 1, ...}
    assert idev.pem_from_cose(cose) == d.public_key_pem


def test_the_client_refuses_what_item_18_never_records():
    with pytest.raises(idev.DeviceRefused, match="backup-eligible"):
        idev.device_body(OWNER, tap.Authenticator(backup_eligible=True), "separate_device", label="synced",
                         endorsed_by="verified", not_before=T0, expires=T0 + DAY, vp={}, verified_at=T0)
    with pytest.raises(idev.DeviceRefused, match="class"):
        idev.device_body(OWNER, tap.Authenticator(), "platform", label="laptop", endorsed_by="verified",
                         not_before=T0, expires=T0 + DAY, vp={}, verified_at=T0)
    with pytest.raises(idev.DeviceRefused, match="one year"):
        idev.device_body(OWNER, tap.Authenticator(), "roaming", label="key", endorsed_by="verified",
                         not_before=T0, expires=T0 + 366 * DAY, vp={}, verified_at=T0)
    with pytest.raises(idev.DeviceRefused, match="first device"):
        idev.device_body(OWNER, tap.Authenticator(), "roaming", label="key", endorsed_by="verified",
                         not_before=T0, expires=T0 + DAY)


def test_a_first_device_approves_only_after_its_24_hour_wait():
    o = Owner()
    assert o.check(at=T0 + DAY - 1)[0] == "the approving device is still within its 24-hour wait"
    why, device = o.check(at=T0 + DAY)
    assert why is None and device["class"] == "separate_device" and device["ctid"] == o.chain[0]["ctid"]
    assert o.check(at=T0 + 366 * DAY)[0] == "the approving device's record has expired"


def test_a_first_device_needs_an_active_provider_its_key_and_a_prompt_registration():
    o = Owner()
    o.ledger.vps["tip://vp/v_test"] = ("inactive", o.vp.public_key_hex)
    assert o.check()[0] == "the Verification Provider of the first device is inactive"
    o.ledger.vps["tip://vp/v_test"] = ("disputed", None)
    assert o.check()[0] == "the Verification Provider of the first device is disputed"
    # The provider changed its key: a node keeps one key, so the old device ends.
    o.ledger.vps["tip://vp/v_test"] = ("active", ta.Signer.generate().public_key_hex)
    assert "no longer lists" in o.check()[0]
    # Signed by someone else under the provider's name.
    o2 = Owner()
    rec = o2.chain[0]["record"]
    forged = {"body": rec["body"], "endorsement": {"vp_signature": idev.first_device(ta.Signer.generate(),
                                                                                    rec["body"])["endorsement"]["vp_signature"]}}
    o2.ledger.vps["tip://vp/v_test"] = ("active", o2.vp.public_key_hex)
    chain = [idev.chain_entry(forged, o2.chain[0]["ctid"])]
    assert "signature on the first device does not verify" in o2.check(chain)[0]
    # Registered more than 10 minutes after not_before (and verified_at).
    o3 = Owner()
    rec = o3.chain[0]["record"]
    late = o3.ledger.register(rec, OWNER, T0 + 11 * MIN)
    assert "more than 10 minutes after its not_before" in o3.check([idev.chain_entry(rec, late)], at=T0 + 2 * DAY)[0]


def test_only_the_owners_registration_counts():
    o = Owner()
    rec = o.chain[0]["record"]
    ctid = o.ledger.register(rec, "tip://id/IN-someone-else", T0)
    assert "not registered by the approver's TIP-ID" in o.check([idev.chain_entry(rec, ctid)])[0]
    why, _ = idev.check_chain(o.chain, "tip://id/IN-someone-else", T0 + 2 * DAY, o.ledger)
    assert why == "chain record 0 is not the approver's device"


def test_a_later_device_is_endorsed_by_a_usable_one_and_waits_its_own_24_hours():
    o = Owner()
    key = tap.Authenticator()
    chain = o.add(o.phone, key, o.chain, registered_at=T0 + DAY + HOUR)
    assert o.check(chain, at=T0 + 2 * DAY, device=key)[0] == "the approving device is still within its 24-hour wait"
    why, device = o.check(chain, at=T0 + 2 * DAY + 2 * HOUR, device=key)
    assert why is None and device["class"] == "roaming"
    # Endorsed while the endorsing device was still within its own wait.
    early = o.add(o.phone, tap.Authenticator(), o.chain, registered_at=T0 + HOUR)
    assert o.check(early, at=T0 + 3 * DAY, device=tap.Authenticator())[0] \
        == "chain record 1 endorsed before its 24-hour wait ended"


def test_an_endorsement_must_come_from_the_endorsing_device_over_the_new_body():
    o = Owner()
    key = tap.Authenticator()
    chain = o.add(tap.Authenticator(), key, o.chain, registered_at=T0 + DAY + HOUR)   # a stranger's credential
    assert "endorsement of chain record 0 does not verify" in o.check(chain, at=T0 + 3 * DAY, device=key)[0]
    # An assertion over another body.
    chain = o.add(o.phone, key, o.chain, registered_at=T0 + DAY + HOUR)
    other = idev.later_device(o.phone, {**chain[0]["record"]["body"], "label": "other"})
    swapped = [{**chain[0], "record": {**chain[0]["record"], "endorsement": other["endorsement"]}}] + chain[1:]
    assert "another challenge" in o.check(swapped, at=T0 + 3 * DAY, device=key)[0]
    # endorsed_by must name the next record, and the chain must end at a first device.
    assert o.check(chain[:1], at=T0 + 3 * DAY, device=key)[0] == "the chain does not end at a first device"
    assert o.check(list(reversed(chain)), at=T0 + 3 * DAY)[0] == "chain record 0 is a first device but the chain goes on"


def test_a_synced_credential_never_approves_or_endorses():
    o = Owner()
    o.phone.backup_eligible = True                     # the credential became synced
    assert "backup eligible" in o.check()[0]
    key = tap.Authenticator()
    chain = o.add(o.phone, key, o.chain, registered_at=T0 + DAY + HOUR)
    assert "backup eligible" in o.check(chain, at=T0 + 3 * DAY, device=key)[0]


def test_every_assertion_is_checked_against_the_records_rp_id_and_the_origins():
    o = Owner()
    why, _ = idev.check_chain(o.chain, OWNER, T0 + 2 * DAY, o.ledger, assertion=o.phone.assert_(CH, "https://evil.example"),
                              challenge=CH)
    assert why == "the WebAuthn assertion was made at another origin"
    o.phone.rp_id = "bank.example"                     # asserting for another relying party
    assert o.check()[0] == "the WebAuthn assertion was made for another relying party"


def test_a_retracted_device_record_never_counts_again():
    o = Owner()
    o.ledger.retractions.add(o.chain[0]["ctid"])
    assert o.check()[0] == "the approving device's record was retracted"
    # The same bytes registered again do not bring the device back.
    rec = o.chain[0]["record"]
    again = o.ledger.register(rec, OWNER, T0 + 5 * MIN)
    assert o.check([idev.chain_entry(rec, again)], at=T0 + 2 * DAY)[0] == "the approving device's record was retracted"


def test_the_chain_is_at_most_ten_records():
    o = Owner()
    chain, at = o.chain, T0
    for _ in range(10):
        at += DAY + HOUR
        chain = o.add(o.phone if len(chain) == 1 else nxt, (nxt := tap.Authenticator()), chain, registered_at=at)
    assert len(chain) == 11
    assert o.check(chain, at=at + 2 * DAY, device=nxt)[0] == "the device chain is longer than 10 records"


def test_the_verifier_checks_the_chain_at_decided_at_less_the_skew():
    o = Owner()
    site, agent = ta.Signer.generate(), ta.Signer.generate()
    desk = tap.ApprovalDesk(site, lambda: T0 + DAY + 4 * MIN, o.ledger, lambda a, c: (True, "", T0 + DAY + 4 * MIN))
    req = ta.make_request(agent, [], "delete", "https://a.example/x", T0 + DAY)
    ch = desk.challenge(req)
    ap = tap.make_approval(OWNER, req, ch, o.phone, T0 + DAY, T0 + DAY + 5 * MIN, device_chain=o.chain)
    why, fields = desk.check(ap, req, {"body": {"issuer": OWNER}}, "tip://c/AG-approval")
    assert why is None and fields["approval_device"] == o.chain[0]["ctid"]
    receipt = {**fields, "site_key": site.public_key_hex, "decided_at": T0 + DAY + 4 * MIN}
    # Decided 4 minutes after the wait ended: with 5 minutes of allowed skew
    # the verifier cannot show the wait had passed.
    problem, unchecked = tap.verify_recorded(ap, req, receipt, OWNER, o.ledger)
    assert problem == "device_not_usable: the approving device is still within its 24-hour wait"
    receipt["decided_at"] = T0 + DAY + 6 * MIN
    assert tap.verify_recorded(ap, req, receipt, OWNER, o.ledger) == (None, [])
    assert tap.verify_recorded(ap, req, receipt, OWNER, None) == (None, ["approval_device"])
    assert tap.verify_recorded(ap, req, {**receipt, "approval_device": "tip://c/AG-other"}, OWNER, o.ledger)[0] \
        == "the receipt names another approval device"


# -- On a running TIP node ----------------------------------------------------

VP_ID = "tip://vp/v_local_adoption"
VP = ta.Signer.from_seed(bytes.fromhex(ta.shake256("local adoption vp")))   # the local node's provider (tests only)


def now():
    return int(time.time() * 1000)


def node_first_device(node, site, authenticator, verified_at=None):
    t = now()
    body = idev.device_body(site.tip, authenticator, "separate_device", label="phone", endorsed_by="verified",
                            not_before=t - 1000, expires=t + 30 * DAY,
                            vp={"vp_id": VP_ID, "key_thumbprint": idev.vp_thumbprint(VP.public_key_hex)},
                            verified_at=verified_at or t - 1000)
    rec = idev.first_device(VP, body)
    ctid = sa.register_digest(node, idev.digest(body), site.sign_register)["ctid"]
    commit(node)
    return [idev.chain_entry(rec, ctid)], t


def _retract(node, site, ctid):
    import interim_records as ir
    out = post(f"{node}/v1/content/{ctid.replace('/', '%2F').replace(':', '%3A')}/retract",
               ir.retract_body(site.signer, site.tip, ctid))
    assert "data" in out or out.get("ok"), out
    commit(node)


def test_device_records_read_from_a_node(node):
    assert get(f"{node}/v1/vp/{VP_ID.replace('/', '%2F').replace(':', '%3A')}")["data"]["public_key"] \
        == VP.public_key_hex
    site = Site(node, 40)
    d = TipNodeDirectory([{"url": node, "operator": "operator-1"}])
    d.follow(site.tip)
    assert d.sync()
    ledger = idev.node_ledger(node, d)
    phone = tap.Authenticator()
    chain, t = node_first_device(node, site, phone)
    assert idev.check_chain(chain, site.tip, t + HOUR, ledger)[0] == "the approving device is still within its 24-hour wait"
    why, device = idev.check_chain(chain, site.tip, t + DAY + HOUR, ledger, assertion=phone.assert_(CH), challenge=CH)
    assert why is None and device["ctid"] == chain[0]["ctid"]
    # A device the phone endorses at once is refused: the phone was within its wait.
    key = tap.Authenticator()
    body = idev.device_body(site.tip, key, "roaming", label="key", endorsed_by=idev.link(chain[0]["record"], chain[0]["ctid"]),
                            not_before=now() - 1000, expires=now() + DAY)
    rec = idev.later_device(phone, body)
    kctid = sa.register_digest(node, idev.digest(body), site.sign_register)["ctid"]
    commit(node)
    assert idev.check_chain([idev.chain_entry(rec, kctid)] + chain, site.tip, t + 3 * DAY, ledger)[0] \
        == "chain record 1 endorsed before its 24-hour wait ended"
    # The owner removes the phone: its record never counts again.
    _retract(node, site, chain[0]["ctid"])
    assert idev.check_chain(chain, site.tip, t + DAY + HOUR, ledger)[0] == "the approving device's record was retracted"


def test_a_first_device_registered_late_after_verification_does_not_count(node):
    site = Site(node, 41)
    d = TipNodeDirectory([{"url": node, "operator": "operator-1"}])
    d.follow(site.tip)
    assert d.sync()
    chain, t = node_first_device(node, site, tap.Authenticator(), verified_at=now() - 11 * MIN)
    assert idev.check_chain(chain, site.tip, t + 2 * DAY, idev.node_ledger(node, d))[0] \
        == "the first device was registered more than 10 minutes after verified_at"


def test_the_providers_status_is_read_under_item_6(node, node_b):
    site = Site(node, 42)
    post(f"{node_b}/_harness/identity", {"tip_id": site.tip, "seed_hex": site.seed.hex()})
    d = TipNodeDirectory([{"url": node, "operator": "operator-1"}, {"url": node_b, "operator": "operator-2"}])
    d.follow(site.tip)
    assert d.sync()
    ledger = idev.node_ledger(node, d)
    chain, t = node_first_device(node, site, tap.Authenticator())
    assert idev.check_chain(chain, site.tip, t + DAY + HOUR, ledger)[0] is None
    try:
        post(f"{node_b}/_harness/set-vp-status", {"status": "suspended"})
        assert idev.check_chain(chain, site.tip, t + DAY + HOUR, ledger)[0] \
            == "the Verification Provider of the first device is disputed"
        assert [(x["operator"], x["kind"]) for x in d.dissent()] == [("operator-2", "vp_inactive")]
        post(f"{node}/_harness/set-vp-status", {"status": "suspended"})
        assert idev.check_chain(chain, site.tip, t + DAY + HOUR, ledger)[0] \
            == "the Verification Provider of the first device is inactive"
    finally:
        post(f"{node}/_harness/set-vp-status", {"status": "active"})
        post(f"{node_b}/_harness/set-vp-status", {"status": "active"})
