"""TIP for AI Agents 1.11, Section 23.2 (the interim profile), item by item.
Synthetic data only."""

import pytest

import interim_profile as ip
import tip_agentic as ta

T0 = 1_800_000_000_000
MIN = 60_000
HOUR = 60 * MIN
DOCS = "https://clinic.example/records/"
INTERIM = {"profile": "interim", "issuer_epoch": 0, "max_status_age": 2 * MIN}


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

    def mandate(self, actions, *, fields=INTERIM, issued=None, start=None, end=None, parent=None,
                issuer=None, subject=None):
        issued = self.now if issued is None else issued
        signer, ident = issuer or (self.owner, self.owner_id)
        return ta.issue_delegation(signer, ident, (subject or self.agent).public_key_hex,
                                   ta.make_scope(actions, [DOCS]),
                                   issued if start is None else start,
                                   issued + HOUR if end is None else end,
                                   parent=parent, issued_at=issued, profile_fields=dict(fields))

    def act(self, chain, action, resource=DOCS + "note-1", approval=None, signer=None, request=None):
        self.now += 1000
        content = b"synthetic update" if action in ("edit", "create") else None
        base = self.gw.store.get(resource) if action in ("edit", "delete") else None
        req = request or ta.make_request(signer or self.agent, [ta.record_id(m) for m in chain], action,
                                         resource, self.now, content=content, base=base)
        out = self.gw.submit(req, chain, content=content, approval=approval)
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
    for extra in ({"status_ref": "x"}, {"sponsor": "x"}, {"signers": []}, {"issuer_epoch": 1}):
        _, out = c.act([c.mandate(["read"], fields={**INTERIM, **extra})], "read")
        assert decided(out)[1].startswith("interim_not_allowed")


def test_item_13_writes_need_live():
    c = Clinic()
    _, out = c.act([c.mandate(["edit"])], "edit")
    assert decided(out)[1].startswith("live_required")
    live = {**INTERIM, "live": {"key": c.owner.public_key_hex}}
    _, out = c.act([c.mandate(["edit"], fields=live)], "edit")
    assert decided(out)[0] == "committed"
    assert ip.verb("edit") == "update" and ip.verb("grade_change") == "update"


def test_item_16_delete_needs_the_root_issuers_approval_for_that_one_request():
    c = Clinic()
    live = {**INTERIM, "live": {"key": c.owner.public_key_hex}}
    m = c.mandate(["delete"], fields=live)
    _, out = c.act([m], "delete")
    assert decided(out)[1].startswith("approval_required")

    c.now += 1000
    req = ta.make_request(c.agent, [ta.record_id(m)], "delete", DOCS + "note-1", c.now,
                          base=c.gw.store[DOCS + "note-1"])
    by_other = ta.issue_approval(c.other, c.other_id, req, c.now, c.now + MIN)
    _, out = c.act([m], "delete", request=req, approval=by_other)
    assert "only the root Mandate's issuer may approve" in decided(out)[1]

    c.now += 1000
    req = ta.make_request(c.agent, [ta.record_id(m)], "delete", DOCS + "note-1", c.now,
                          base=c.gw.store[DOCS + "note-1"])
    ok = ta.issue_approval(c.owner, c.owner_id, req, c.now, c.now + MIN)
    _, out = c.act([m], "delete", request=req, approval=ok)
    assert decided(out)[0] == "committed"
    assert out["receipt"]["body"]["approval"] == ta.record_id(ok)
    v = ip.verify(ta.evidence_bundle(req, out, [m], approval=ok), c.directory)
    assert v["result"] == "indeterminate" and "approved" in v["qualifiers"]

    # The same approval cannot be used again.
    assert ip.approval_problem(ok, req, m, [c.agent.public_key_hex], c.directory, c.now, {ta.record_id(ok)}) \
        == "this approval was already used"


def test_item_16_only_a_root_mandate_may_grant_an_approval_verb():
    c = Clinic()
    live = {**INTERIM, "live": {"key": c.owner.public_key_hex}, "max_depth": 1}
    root = c.mandate(["delete", "read"], fields=live)
    helper = ta.Signer.generate()
    child = c.mandate(["delete"], parent=ta.record_id(root), fields=live,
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


def test_the_default_site_behaviour_is_unchanged():
    c = Clinic(profile=None)
    m = ta.issue_delegation(c.owner, c.owner_id, c.agent.public_key_hex, ta.make_scope(["read"], [DOCS]),
                            c.now - HOUR, c.now + 48 * HOUR)
    _, out = c.act([m], "read")
    assert decided(out)[0] == "committed" and "profile" not in out["receipt"]["body"]
    with pytest.raises(ValueError):
        ta.SiteGateway(ta.Signer.generate(), "tip://id/IN-x", c.directory, lambda: c.now, profile="full")
