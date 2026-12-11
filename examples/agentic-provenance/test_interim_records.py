"""Interim agent records and interim key records on a running TIP node
(TIP for AI Agents 1.11, Section 23.2 items 8 and 9)."""

import time

import pytest

import interim_records as ir
import rfc9162
import seal_anchor as sa
import tip_agentic as ta
from test_seal_anchor import HOUR, Site, commit, node  # noqa: F401  (module fixture)
from test_tip_node import node_b, post, pytestmark  # noqa: F401
from tip_node import TipNodeDirectory

DAY = 24 * HOUR
NOTES = "https://clinic.example/notes/"


def now():
    return int(time.time() * 1000)


def directory_for(node, *sites):
    d = TipNodeDirectory([{"url": node, "operator": "operator-1"}])
    for s in sites:
        d.follow(s.tip)
    assert d.sync()
    return d


def registered_agent_record(node, controller, agent, **kw):
    t = now()
    rec = ir.agent_record(controller.signer, controller.tip, agent, display_name="claims helper",
                          stop_uri="https://ops.example/stop", log_key_hex=ta.Signer.generate().public_key_hex,
                          not_before=kw.get("not_before", t - 60_000), expires=kw.get("expires", t + DAY))
    ctid = sa.register_digest(node, ir.digest(rec), controller.sign_register)["ctid"]
    commit(node)
    return rec, ctid


def test_an_agent_record_is_signed_twice_registered_and_checked(node):
    controller = Site(node, 50)
    agent = ta.Signer.generate()
    d = directory_for(node, controller)
    rec, ctid = registered_agent_record(node, controller, agent)
    why, effective = ir.check_registered(rec, ctid, node, d, now())
    assert why is None and effective <= now()
    # Each signature and the thumbprint are checked.
    bad = {**rec, "agent_key_signature": rec["controller_signature"]}
    assert ir.check_registered(bad, ctid, node, d, now())[0] == "agent_key_signature is not valid"
    bad = {**rec, "body": {**rec["body"], "display_name": "something else"}}
    assert "controller_signature" in ir.check_registered(bad, ctid, node, d, now())[0]
    with pytest.raises(ValueError):
        ir.agent_record(controller.signer, controller.tip, agent, display_name="x", stop_uri="https://x/s",
                        log_key_hex=agent.public_key_hex, not_before=0, expires=31 * DAY)


def test_only_the_controllers_registration_counts(node):
    controller, stranger = Site(node, 51), Site(node, 52)
    agent = ta.Signer.generate()
    d = directory_for(node, controller, stranger)
    t = now()
    rec = ir.agent_record(controller.signer, controller.tip, agent, display_name="x", stop_uri="https://x/s",
                          log_key_hex=agent.public_key_hex, not_before=t - 1000, expires=t + DAY)
    ctid = sa.register_digest(node, ir.digest(rec), stranger.sign_register)["ctid"]
    commit(node)
    assert "not signed by the expected TIP-ID" in ir.check_registered(rec, ctid, node, d, now())[0]
    # A record whose not_before is later than now is not yet in effect.
    later, lctid = registered_agent_record(node, controller, agent, not_before=now() + HOUR, expires=now() + DAY)
    assert ir.check_registered(later, lctid, node, d, now())[0] == "record not yet in effect"


def test_the_site_refuses_a_mandate_whose_agent_record_is_missing_wrong_or_withdrawn(node):
    controller = Site(node, 53)
    agent, other_agent = ta.Signer.generate(), ta.Signer.generate()
    d = directory_for(node, controller)
    rec, ctid = registered_agent_record(node, controller, agent)
    presented = {ctid: rec}
    site = ta.Signer.generate()
    gw = ta.SiteGateway(site, "tip://id/US-site", d, now, profile="interim")
    gw.store[NOTES + "a"] = b"synthetic note"
    gw.agent_record_check = ir.subject_record_check(node, d, presented)
    fields = {"profile": "interim", "issuer_epoch": 0, "max_status_age": 60, "on_status_unavailable": "refuse",
              "max_depth": 0}

    def read(signer, subject_record):
        t = now()
        m = ta.issue_delegation(controller.signer, controller.tip, signer.public_key_hex,
                                ta.make_scope(["read"], [NOTES]), t - 1000, t + HOUR, issued_at=t,
                                profile_fields={**fields, "subject_record": subject_record})
        req = ta.make_request(signer, [ta.record_id(m)], "read", NOTES + "a", now())
        return gw.submit(req, [m])["receipt"]["body"]

    good = {"ctid": ctid, "digest": ir.digest(rec)}
    r = read(agent, good)
    assert r["decision"] == "committed", r["reason"]
    assert r["receipt_key_id"] == ir.thumbprint(site.public_key_hex) == rfc9162.receipt_key_id(site.public_key_hex)
    assert read(other_agent, good)["reason"] == "interim_not_allowed: the record is for a different key"
    assert read(agent, {"ctid": ctid, "digest": "00" * 32})["reason"].startswith("interim_not_allowed: the record's digest")
    assert read(agent, "rec-1")["reason"].startswith("interim_not_allowed: subject_record must carry")
    # The controller withdraws the record through the node's public retract endpoint.
    out = post(f"{node}/v1/content/{ctid.replace('/', '%2F').replace(':', '%3A')}/retract",
               ir.retract_body(controller.signer, controller.tip, ctid))
    assert "data" in out or out.get("ok"), out
    commit(node)
    assert read(agent, good)["reason"] == "record_withdrawn: the content record was retracted"


def test_a_site_key_record_names_its_receipt_key_and_is_registered(node):
    owner = Site(node, 54)
    d = directory_for(node, owner)
    post(f"{node}/_harness/bind-domain", {"domain": "clinic.example", "tip_id": owner.tip})
    receipt_key = ta.Signer.generate()
    t = now()
    rec = ir.key_record(owner.signer, owner.tip, receipt_key, use="receipt", origins=["https://clinic.example"],
                        log_id="log-1", not_before=t - 1000, expires=t + 7 * DAY)
    ctid = sa.register_digest(node, ir.digest(rec), owner.sign_register)["ctid"]
    commit(node)
    assert ir.check_registered(rec, ctid, node, d, now()) [0] is None
    assert rec["body"]["key_thumbprint"] == rfc9162.receipt_key_id(receipt_key.public_key_hex)
    with pytest.raises(ValueError):
        ir.key_record(owner.signer, owner.tip, receipt_key, use="anything", origins=[], log_id="l",
                      not_before=t, expires=t + DAY)
    swapped = {**rec, "key_signature": owner.signer.sign_body(rec["body"])["sig"]}
    assert ir.check_registered(swapped, ctid, node, d, now())[0] == "key_signature is not valid"


def test_a_key_shown_under_two_controllers_is_refused(node):
    a, b = Site(node, 6), Site(node, 7)
    agent = ta.Signer.generate()
    d = directory_for(node, a, b)
    rec_a, ctid_a = registered_agent_record(node, a, agent)
    rec_b, ctid_b = registered_agent_record(node, b, agent)
    check = ir.subject_record_check(node, d, {ctid_a: rec_a, ctid_b: rec_b})
    assert check({"ctid": ctid_a, "digest": ir.digest(rec_a)}, agent.public_key_hex, now()) == \
        "interim_not_allowed: the key is shown under two controllers"
    assert ir.subject_record_check(node, d, {ctid_a: rec_a})(
        {"ctid": ctid_a, "digest": ir.digest(rec_a)}, agent.public_key_hex, now()) is None


def test_a_record_signed_with_a_replaced_key_ends_at_the_key_change(node):
    from test_tip_node import Hospital
    h = Hospital(node)
    agent = ta.Signer.generate()
    t = now()
    rec = ir.agent_record(h.signer, h.tip, agent, display_name="x", stop_uri="https://x/s",
                          log_key_hex=agent.public_key_hex, not_before=t - 1000, expires=t + DAY)
    owner = type("O", (), {"sign_register": lambda self, text: post(f"{node}/_harness/sign-content", {
        "tip_id": h.tip, "seed_hex": h.seed.hex(), "content": text, "origin_code": "AG"})})()
    ctid = sa.register_digest(node, ir.digest(rec), owner.sign_register)["ctid"]
    commit(node)
    assert h.directory.sync()
    assert ir.check_registered(rec, ctid, node, h.directory, now())[0] is None
    h.rotate(bytes([99]) * 32)
    assert h.directory.sync()
    assert ir.check_registered(rec, ctid, node, h.directory, now())[0] == \
        "record_withdrawn: signed with a key that has since been replaced"


def test_receipt_and_launcher_keys_count_only_for_origins_bound_to_the_owner(node):
    owner, other = Site(node, 8), Site(node, 9)
    d = directory_for(node, owner, other)
    post(f"{node}/_harness/bind-domain", {"domain": "clinic-57.example", "tip_id": owner.tip})
    post(f"{node}/_harness/bind-domain", {"domain": "other-58.example", "tip_id": other.tip})
    post(f"{node}/_harness/bind-domain", {"domain": "clinic-8.example", "tip_id": other.tip})
    t = now()

    def registered(use, origins=(), sources=()):
        key = ta.Signer.generate()
        rec = ir.key_record(owner.signer, owner.tip, key, use=use, origins=list(origins), sources=list(sources),
                            log_id="log-1", not_before=t - 1000, expires=t + DAY)
        ctid = sa.register_digest(node, ir.digest(rec), owner.sign_register)["ctid"]
        commit(node)
        return rec, ctid

    for use in ("receipt", "counter", "launcher"):
        rec, ctid = registered(use, ["https://clinic-57.example"])
        assert ir.check_registered(rec, ctid, node, d, now())[0] is None, use
    rec, ctid = registered("receipt", ["https://other-58.example"])
    assert ir.check_registered(rec, ctid, node, d, now())[0].startswith("origin_unbound")
    rec, ctid = registered("launcher", ["https://unbound.example"])
    assert ir.check_registered(rec, ctid, node, d, now())[0].startswith("origin_unbound")
    rec, ctid = registered("event_source", sources=[owner.tip])
    assert ir.check_registered(rec, ctid, node, d, now())[0] is None
    rec, ctid = registered("event_source", sources=["https://clinic-8.example"])
    assert ir.check_registered(rec, ctid, node, d, now())[0].startswith("origin_unbound")
    with pytest.raises(ValueError):
        ir.key_record(owner.signer, owner.tip, ta.Signer.generate(), use="launcher", log_id="l",
                      not_before=t, expires=t + DAY)


def _retract(node, site, ctid):
    out = post(f"{node}/v1/content/{ctid.replace('/', '%2F').replace(':', '%3A')}/retract",
               ir.retract_body(site.signer, site.tip, ctid))
    assert "data" in out or out.get("ok"), out
    commit(node)


def test_a_retraction_one_operator_reports_alone_stops_the_chain_as_dissent(node, node_b):
    # Item 6 (1.12) applied to withdrawn interim records: a lone report is not
    # taken as fact, but the record is not used either.
    controller = Site(node, 45)
    agent = ta.Signer.generate()
    d = TipNodeDirectory([{"url": node, "operator": "operator-1"}, {"url": node_b, "operator": "operator-2"}])
    post(f"{node_b}/_harness/identity", {"tip_id": controller.tip, "seed_hex": controller.seed.hex()})
    d.follow(controller.tip)
    assert d.sync()
    rec, ctid = registered_agent_record(node, controller, agent)
    assert ir.check_registered(rec, ctid, node, d, now())[0] is None
    _retract(node, controller, ctid)
    why, _ = ir.check_registered(rec, ctid, node, d, now())
    assert why.startswith("status_unavailable")
    [entry] = d.dissent()
    assert (entry["operator"], entry["kind"], entry["subject"]) == ("operator-1", "record_withdrawn", ctid)
    check = ir.subject_record_check(node, d, {ctid: rec})
    assert check({"ctid": ctid, "digest": ir.digest(rec)}, agent.public_key_hex, now()).startswith("status_unavailable")


def test_a_retraction_two_operators_report_is_a_withdrawal(node):
    controller = Site(node, 46)
    agent = ta.Signer.generate()
    # Two operators reading the same ledger state.
    d = TipNodeDirectory([{"url": node, "operator": "operator-1"}, {"url": node, "operator": "operator-2"}])
    d.follow(controller.tip)
    assert d.sync()
    rec, ctid = registered_agent_record(node, controller, agent)
    _retract(node, controller, ctid)
    assert ir.check_registered(rec, ctid, node, d, now())[0] == "record_withdrawn: the content record was retracted"
    assert d.dissent() == []
