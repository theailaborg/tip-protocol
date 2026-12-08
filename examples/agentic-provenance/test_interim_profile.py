"""TIP for AI Agents 1.11, Section 23.2 (the interim profile), item by item.
Synthetic data only."""

import pytest

import interim_devices as idev
import interim_profile as ip
import live_status as ls
import tip_agentic as ta
import tip_approval as tap

T0 = 1_800_000_000_000
MIN = 60_000
HOUR = 60 * MIN
DOCS = "https://clinic.example/records/"
INTERIM = {"profile": "interim", "issuer_epoch": 0, "max_status_age": 120, "on_status_unavailable": "refuse"}
ORIGIN = "https://clinic.example"


class Clinic:
    def __init__(self, profile="interim"):
        self.now = T0
        self.directory = ta.IdentityDirectory()
        self.owner = ta.Signer.generate()
        self.owner_id = ta.tip_id("IN", self.owner.public_key_hex)
        self.directory.register(self.owner_id, self.owner.public_key_hex)
        self.other = ta.Signer.generate()
        self.other_id = ta.tip_id("IN", self.other.public_key_hex)
        self.directory.register(self.other_id, self.other.public_key_hex)
        site = ta.Signer.generate()
        self.site_id = ta.tip_id("IN", site.public_key_hex)
        self.directory.register(self.site_id, site.public_key_hex)
        self.gw = ta.SiteGateway(site, self.site_id, self.directory, lambda: self.now,
                                 profile=profile, stop_uri="https://clinic.example/tip/stop")
        self.gw.store[DOCS + "note-1"] = b"synthetic note 1"
        self.gw.store[DOCS + "note-2"] = b"synthetic note 2"
        self.agent = ta.Signer.generate()
        # Item 13: the owner's live status responder, and the site's check.
        self.responder = ls.Responder(ta.Signer.generate(), "operator-1", "https://live.example/owner",
                                      lambda: self.now, {ORIGIN: site.public_key_hex})
        self.gw.live_check = ls.LiveCheck(site, ORIGIN, lambda uri, req: self.responder.answer(req))
        # Item 16: the owner's second device, and the site's approval desk. The
        # anchor here is a stand-in ledger; test_seal_anchor.py uses a real node.
        # Item 18 (1.12): the device is named by an interim device record,
        # recorded two days earlier, on a stand-in ledger (test_interim_devices.py
        # covers the record's rules and a real node).
        self.device = tap.Authenticator()
        self.ledger = {}
        self.devices = idev.MemoryLedger()
        self.chain = idev.enroll_first_device(self.devices, self.owner_id, self.device, T0 - 2 * 24 * HOUR)
        self.directory.approval_devices = self.devices
        self.gw.approval_desk = tap.ApprovalDesk(site, lambda: self.now, self.devices, self.anchor)
        # These tests step through many approvals at one instant; the
        # challenge rate limit has its own tests (test_approval_limits.py).
        self.gw.approval_desk.max_per_window = self.gw.approval_desk.max_open = 100
        self.gw.held_for = {DOCS: self.owner_id}
        # Item 8: the agent's interim agent record (checked on a node in test_interim_records.py).
        self.record = {"ctid": "tip://c/AG-record", "digest": "ab" * 32}
        self.gw.agent_record_check = lambda sr, key, now: (
            None if sr == self.record and key == self.agent.public_key_hex else "interim_not_allowed: wrong record")

    def anchor(self, approval, ctid):
        entry = self.ledger.get(ctid)
        if entry is None:
            return False, "registration not committed", None
        if entry != (tap.approval_digest(approval), approval["approver"]):
            return False, "the registration is not this record's digest", None
        return True, "", self.now - 500

    def writer_fields(self, *verbs, **more):
        f = {**INTERIM, "live": ls.live_field(self.responder), **more}
        if any(ip.verb(v) in ip.APPROVAL_VERBS for v in verbs):
            f.update({"subject_record": self.record, "step_up": sorted({ip.verb(v) for v in verbs} & set(ip.APPROVAL_VERBS)),
                      "approval_policy": {"threshold": 1, "approvers": [self.owner_id], "timeout": 300}})
        return f

    def approve(self, req, approver=None, device=None, register=True):
        ch = self.gw.approval_desk.challenge(req)
        ap = tap.make_approval(approver or self.owner_id, req, ch, device or self.device, self.now, self.now + 5 * MIN,
                               device_chain=self.chain)
        ctid = f"tip://c/AG-{len(self.ledger)}"
        if register:
            self.ledger[ctid] = (tap.approval_digest(ap), ap["approver"])
        return ap, ctid

    def mandate(self, actions, *, fields=None, issued=None, start=None, end=None, parent=None,
                issuer=None, subject=None):
        fields = self.writer_fields(*actions) if fields is None else fields
        issued = self.now if issued is None else issued
        signer, ident = issuer or (self.owner, self.owner_id)
        return ta.issue_delegation(signer, ident, (subject or self.agent).public_key_hex,
                                   ta.make_scope(actions, [DOCS]),
                                   issued if start is None else start,
                                   issued + HOUR if end is None else end,
                                   parent=parent, issued_at=issued, profile_fields=dict(fields))

    def act(self, chain, action, resource=DOCS + "note-1", approval=None, signer=None, request=None, anchor_ctid=None):
        self.now += 1000
        content = b"synthetic update" if action in ("edit", "create") else None
        base = self.gw.store.get(resource) if action in ("edit", "delete") else None
        req = request or ta.make_request(signer or self.agent, [ta.record_id(m) for m in chain], action,
                                         resource, self.now, content=content, base=base)
        out = self.gw.submit(req, chain, content=content, approval=approval, anchor_ctid=anchor_ctid)
        return req, out


def decided(out):
    b = out["receipt"]["body"]
    return b["decision"], b["reason"]


def test_item_1_profile_is_declared_by_mandate_site_and_receipt():
    c = Clinic()
    m = c.mandate(["read"])
    req, out = c.act([m], "read")
    assert decided(out)[0] == "committed"
    assert out["receipt"]["body"]["profile"] == "interim"
    assert c.gw.endpoint_definition()["profile"] == "interim"
    assert c.gw.endpoint_definition()["stop_uri"] == "https://clinic.example/tip/stop"
    # A Mandate without the profile, or with another one, is refused.
    for fields in ({}, {**INTERIM, "profile": "full"}):
        _, out = c.act([c.mandate(["read"], fields=fields)], "read")
        assert decided(out)[1].startswith("profile_mismatch")


def test_item_2_a_personal_or_an_organizations_tip_id_signs_the_root():
    c = Clinic()
    org = ta.Signer.generate()
    org_id = ta.tip_id("IN", org.public_key_hex)
    c.directory.register(org_id, org.public_key_hex, role="principal")   # an organization's TIP-ID
    for issuer in ((c.owner, c.owner_id), (org, org_id)):
        _, out = c.act([c.mandate(["read"], fields=INTERIM, issuer=issuer)], "read")
        assert decided(out)[0] == "committed", issuer[1]
    # A key that is not registered for any TIP-ID cannot sign a root.
    stray = ta.Signer.generate()
    _, out = c.act([c.mandate(["read"], fields=INTERIM, issuer=(stray, ta.tip_id("IN", stray.public_key_hex)))], "read")
    assert decided(out)[0] == "rejected"


def test_item_5_only_the_allowed_verbs():
    c = Clinic()
    assert [ip.verb(a) for a in ("read", "create", "edit", "delete")] == ["read", "create", "update", "delete"]
    for excluded in ip.EXCLUDED_VERBS:
        m = ta.issue_delegation(c.owner, c.owner_id, c.agent.public_key_hex, {"actions": [excluded], "resources": [DOCS]},
                                c.now, c.now + HOUR, issued_at=c.now, profile_fields=INTERIM)
        assert ip.chain_problem([m], excluded)[0] == "interim_not_allowed", excluded
    assert ip.chain_problem([c.mandate(["read"], fields=INTERIM)], "unknown_verb")[0] == "interim_not_allowed"
    with pytest.raises(ValueError):
        ta.make_scope(["transfer"], [DOCS])          # no money endpoint in this example


def test_item_3_root_mandates_are_short():
    c = Clinic()
    _, out = c.act([c.mandate(["read"], end=c.now + 24 * HOUR + 1)], "read")
    assert decided(out)[1].startswith("mandate_too_long")
    _, out = c.act([c.mandate(["read"], start=c.now + 10 * MIN + 1, end=c.now + HOUR)], "read")
    assert decided(out)[0] == "rejected"   # not yet in effect, and too late a start in any case
    assert ip.chain_problem([c.mandate(["read"], start=c.now + 11 * MIN, end=c.now + HOUR)],
                            "read")[0] == "mandate_too_long"
    _, out = c.act([c.mandate(["read"], end=c.now + 24 * HOUR)], "read")
    assert decided(out)[0] == "committed"   # exactly 24 hours is allowed


def test_item_3_max_depth_defaults_to_zero():
    c = Clinic()
    helper = ta.Signer.generate()
    root = c.mandate(["read"], subject=c.agent)
    child = c.mandate(["read"], parent=ta.record_id(root), issuer=(c.agent, ta.agent_id(c.agent.public_key_hex)),
                      subject=helper)
    _, out = c.act([root, child], "read", signer=helper)
    assert decided(out)[0] == "rejected"
    assert ip.chain_problem([root, child], "read")[0] == "interim_not_allowed"
    deep = c.mandate(["read"], fields={**INTERIM, "max_depth": 1})
    child = c.mandate(["read"], parent=ta.record_id(deep), issuer=(c.agent, ta.agent_id(c.agent.public_key_hex)),
                      subject=helper)
    assert ip.chain_problem([deep, child], "read") is None


def test_item_4_fields_left_out_of_the_interim_profile_are_refused():
    c = Clinic()
    for extra in ({"status_ref": "x"}, {"sponsor": "x"}, {"signers": []}, {"issuer_epoch": 1}, {"formats": []},
                  {"counter": "c"}, {"inspection": {}}, {"attestation_max_age": 60}, {"break_glass": True},
                  {"on_status_unavailable": "continue"}, {"max_status_age": 0}):
        _, out = c.act([c.mandate(["read"], fields={**INTERIM, **extra})], "read")
        assert decided(out)[1].startswith("interim_not_allowed"), extra
    for missing in ("max_status_age", "on_status_unavailable"):
        _, out = c.act([c.mandate(["read"], fields={k: v for k, v in INTERIM.items() if k != missing})], "read")
        assert decided(out)[1].startswith("interim_not_allowed")


def test_item_8_a_mandate_to_an_ephemeral_key_cannot_use_operator_fields():
    c = Clinic()
    _, out = c.act([c.mandate(["read"], fields={**INTERIM, "onward": []})], "read")
    assert decided(out)[1].startswith("operator_required")
    _, out = c.act([c.mandate(["read"], fields={**INTERIM, "onward": [], "subject_record": c.record})], "read")
    assert decided(out)[0] == "committed"


def test_item_12_full_design_parts_stay_off():
    c = Clinic()
    # Pools without signers, approval policy, overrun or step-up on exceeding.
    for pool in ({"budget": {"id": "b", "unit": "calls", "total": 5, "overrun": 1}},
                 {"exposure": {"id": "e", "purpose": "p", "max_subjects": 3, "on_exceeded": "step_up"}}):
        assert ip.chain_problem([c.mandate(["read"], fields={**INTERIM, **pool})], "read")[0] == "interim_not_allowed"
    # TIP Stop All cannot be lifted: there is no resume record under any
    # profile. Mandates the owner signs after the stop are new authority.
    for profile in ("interim", None):
        c = Clinic(profile=profile)
        fields = INTERIM if profile else {}
        m = c.mandate(["read"], fields=fields)
        c.directory.publish_stop(ta.issue_stop_all(c.owner, c.owner_id, c.now), c.now)
        c.now += 1000
        resume = c.owner.sign_body({"schema": ta.SCHEMA, "type": "resume", "issuer": c.owner_id,
            "issuer_key": c.owner.public_key_hex, "declared_at": c.now, "nonce": "00" * 16})
        assert c.directory.publish_stop(resume, c.now) is None
        assert decided(c.act([m], "read")[1])[0] == "rejected"


def test_item_13_writes_need_a_fresh_live_statement():
    c = Clinic()
    _, out = c.act([c.mandate(["edit"], fields=INTERIM)], "edit")
    assert decided(out)[1].startswith("live_required")
    _, out = c.act([c.mandate(["edit"], fields={**INTERIM, "live": {"key": c.owner.public_key_hex}})], "edit")
    assert decided(out)[1].startswith("live_required")          # a live object must name uri, operator, key
    m = c.mandate(["edit"])
    _, out = c.act([m], "edit")
    assert decided(out)[1].startswith("live_stale")              # the responder does not know the mandate yet
    c.responder.register(m)
    _, out = c.act([m], "edit")
    assert decided(out)[0] == "committed"
    assert ip.verb("edit") == "update" and ip.verb("grade_change") == "update"
    # Reads need no live statement.
    _, out = c.act([c.mandate(["read"], fields=INTERIM)], "read")
    assert decided(out)[0] == "committed"


def test_item_13_stopped_suspended_narrowed_stale_and_forked_statements():
    c = Clinic()
    m = c.mandate(["edit", "read"])
    c.responder.register(m)
    mid = ta.record_id(m)
    c.responder.narrow(mid, {"actions": ["read"]})
    assert decided(c.act([m], "edit")[1])[1].startswith("outside_scope")
    c.responder.narrow(mid, {"regions": ["IN"]})
    assert decided(c.act([m], "edit")[1])[1].startswith("cannot_evaluate")
    c.responder.narrow(mid, {"max_subjects": 3})
    assert decided(c.act([m], "edit")[1])[1].startswith("live_widens")
    c.responder.narrow(mid, {"resources": [DOCS]})
    assert decided(c.act([m], "edit")[1])[0] == "committed"
    # A statement older than max_age (120 s here) is stale.
    c.responder.clock = lambda: c.now - 121_000
    assert decided(c.act([m], "edit")[1])[1].startswith("live_stale")
    c.responder.clock = lambda: c.now
    # Suspended, then stopped: refused, and stopped stays.
    c.responder.suspend(mid)
    assert decided(c.act([m], "edit")[1])[1].startswith("live_stopped")
    c.responder.stop(mid)
    assert decided(c.act([m], "edit")[1])[1].startswith("live_stopped")
    # Two different statements with one version: treated as a stolen key.
    c2 = Clinic()
    m2 = c2.mandate(["edit"])
    c2.responder.register(m2)
    assert decided(c2.act([m2], "edit")[1])[0] == "committed"
    entry = c2.responder.mandates[ta.record_id(m2)]
    entry["narrow"] = {"resources": [DOCS]}                      # changed without raising the version
    assert decided(c2.act([m2], "edit")[1])[1] == "live_stopped: two different statements with one version"
    # Once seen, the site treats the mandate as stopped for good: a later,
    # higher version that looks fine is still refused.
    entry["narrow"], entry["version"] = None, entry["version"] + 1
    assert decided(c2.act([m2], "edit")[1])[1].startswith("live_stopped")
    # A statement signed by another key is not accepted.
    c3 = Clinic()
    m3 = c3.mandate(["edit"])
    c3.responder.register(m3)
    c3.responder.key = ta.Signer.generate()
    assert decided(c3.act([m3], "edit")[1])[1].startswith("live_stale")


def delete_request(c, m, resource=DOCS + "note-1"):
    c.now += 1000
    return ta.make_request(c.agent, [ta.record_id(m)], "delete", resource, c.now, base=c.gw.store[resource])


def test_item_16_delete_needs_a_tip_approval_from_a_second_device_registered_first():
    c = Clinic()
    m = c.mandate(["delete"])
    c.responder.register(m)
    _, out = c.act([m], "delete")
    assert decided(out)[1].startswith("approval_required")
    # Approved by someone other than the root issuer.
    req = delete_request(c, m)
    ap, ctid = c.approve(req, approver=c.other_id)
    assert "only the root mandate's issuer" in decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])[1]
    # Approved on a device that did not verify the user.
    req = delete_request(c, m)
    c.device.user_verified = False
    ap, ctid = c.approve(req)
    c.device.user_verified = True
    assert "did not verify the user" in decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])[1]
    # Approved on a device no interim device record names (item 18).
    req = delete_request(c, m)
    ap, ctid = c.approve(req, device=tap.Authenticator())
    assert decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])[1] \
        == "device_not_usable: the assertion is not from the recorded credential"
    req = delete_request(c, m)
    ap, ctid = c.approve(req)
    bare = {**ap, "device_chain": []}
    c.ledger[ctid] = (tap.approval_digest(bare), bare["approver"])
    assert decided(c.act([m], "delete", request=req, approval=bare, anchor_ctid=ctid)[1])[1] \
        == "device_not_usable: no device_chain was sent"
    # Not registered on TIP before the action.
    req = delete_request(c, m)
    ap, ctid = c.approve(req, register=False)
    assert decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])[1].startswith("anchor_unavailable")
    # The approval of one request does not carry to another.
    req = delete_request(c, m)
    ap, ctid = c.approve(req)
    other = delete_request(c, m, DOCS + "note-2")
    assert "another request" in decided(c.act([m], "delete", request=other, approval=ap, anchor_ctid=ctid)[1])[1]
    # The approval from the same browser profile class is refused.
    req = delete_request(c, m)
    ap, ctid = c.approve(req)
    bad = {**ap, "authenticator_class": "platform"}
    c.ledger[ctid] = (tap.approval_digest(bad), bad["approver"])
    assert "separate_device or roaming" in decided(c.act([m], "delete", request=req, approval=bad, anchor_ctid=ctid)[1])[1]
    # A good one commits, once.
    req = delete_request(c, m)
    ap, ctid = c.approve(req)
    _, out = c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)
    assert decided(out)[0] == "committed", decided(out)
    b = out["receipt"]["body"]
    assert b["approval"] == tap.approval_digest(ap) and b["anchor_ctid"] == ctid
    assert b["approval_authenticator_class"] == "separate_device"
    assert b["approval_device"] == c.chain[0]["ctid"]
    bundle = ta.evidence_bundle(req, out, [m], approval=ap)
    v = ip.verify(bundle, c.directory)
    assert v["result"] == "indeterminate" and v["qualifiers"] == ["approved", "anchored_each", "device_checked"], v
    forged = {**bundle, "approval": {**ap, "request": "00" * 32}}
    assert ip.verify(forged, c.directory)["result"] == "invalid"
    # Without ledger reads the device chain and assertion cannot be checked:
    # the verdict names that check and is indeterminate, with no "approved".
    c.directory.approval_devices = None
    base = ta.verify_evidence(bundle, c.directory)
    assert base.status == ta.INDETERMINATE and base.answers["not_checked"] == ["approval_device"]
    v = ip.verify(bundle, c.directory)
    assert v["result"] == "indeterminate" and v["qualifiers"] == [] and v["not_checked"] == ["approval_device"]
    c.directory.approval_devices = c.devices
    c.gw.store[DOCS + "note-1"] = b"synthetic note 1 again"
    assert "already used" in c.gw.approval_desk.check(ap, req, m, ctid)[0]


def test_item_16_mandate_rules_and_what_the_site_holds():
    c = Clinic()
    m = c.mandate(["delete"])
    c.responder.register(m)
    c.gw.held_for = {DOCS + "note-2": c.owner_id}
    req = delete_request(c, m)
    ap, ctid = c.approve(req)
    assert "does not hold this resource" in decided(c.act([m], "delete", request=req, approval=ap, anchor_ctid=ctid)[1])[1]
    f = c.writer_fields("delete")
    for bad, why in (({**f, "approval_policy": {**f["approval_policy"], "threshold": 2}}, "approval_policy"),
                     ({**f, "approval_policy": {**f["approval_policy"], "roles": ["x"]}}, "approval_policy"),
                     ({**f, "approval_policy": {**f["approval_policy"], "approvers": [c.other_id]}}, "approval_policy"),
                     ({**f, "step_up": []}, "step_up"),
                     ({k: v for k, v in f.items() if k != "subject_record"}, "subject_record"),
                     ({**f, "anchor_each": ["read"]}, "anchor_each")):
        problem = ip.chain_problem([c.mandate(["delete"], fields=bad)], "delete")
        assert problem[0] == "interim_not_allowed" and why in problem[1], (why, problem)


def test_item_16_only_a_root_mandate_may_grant_an_approval_verb():
    c = Clinic()
    live = {**c.writer_fields("delete", "read"), "max_depth": 1}
    root = c.mandate(["delete", "read"], fields=live)
    helper = ta.Signer.generate()
    child = c.mandate(["delete"], parent=ta.record_id(root), fields={**INTERIM, "subject_record": c.record},
                      issuer=(c.agent, ta.agent_id(c.agent.public_key_hex)), subject=helper)
    assert ip.chain_problem([root, child], "delete") == ("interim_not_allowed", "only a root Mandate may grant 'delete'")


def test_item_11_the_verifier_never_returns_valid():
    c = Clinic()
    m = c.mandate(["read"])
    req, out = c.act([m], "read")
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [m]), c.directory).status == ta.VALID
    v = ip.verify(ta.evidence_bundle(req, out, [m]), c.directory)
    assert v == {"result": "indeterminate", "evidence": "held", "qualifiers": [], "reasons": []}
    sealed = {**ta.evidence_bundle(req, out, [m]), "seal_published": True}
    assert ip.verify(sealed, c.directory)["evidence"] == "sealed"
    for status in ("result",):
        assert v[status] != "valid"


def test_item_11_a_site_outside_the_profile_or_breaking_it_is_invalid():
    # A site that does not run the interim profile commits a 25-hour Mandate.
    c = Clinic(profile=None)
    m = c.mandate(["read"], end=c.now + 25 * HOUR)
    req, out = c.act([m], "read")
    assert decided(out)[0] == "committed"
    v = ip.verify(ta.evidence_bundle(req, out, [m]), c.directory)
    assert v["result"] == "invalid" and "profile 'interim'" in v["reasons"][0]
    # A tampered receipt is invalid, not indeterminate.
    c = Clinic()
    m = c.mandate(["read"])
    req, out = c.act([m], "read")
    bad = ta.evidence_bundle(req, out, [m])
    bad["receipt"] = {"body": {**bad["receipt"]["body"], "decision": "rejected"}, "sig": bad["receipt"]["sig"]}
    assert ip.verify(bad, c.directory)["result"] == "invalid"


def test_the_default_site_behavior_is_unchanged():
    c = Clinic(profile=None)
    m = ta.issue_delegation(c.owner, c.owner_id, c.agent.public_key_hex, ta.make_scope(["read"], [DOCS]),
                            c.now - HOUR, c.now + 48 * HOUR)
    _, out = c.act([m], "read")
    assert decided(out)[0] == "committed" and "profile" not in out["receipt"]["body"]
    with pytest.raises(ValueError):
        ta.SiteGateway(ta.Signer.generate(), "tip://id/IN-x", c.directory, lambda: c.now, profile="full")
