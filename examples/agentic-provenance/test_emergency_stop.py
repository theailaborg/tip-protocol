"""The emergency stop end to end on a running TIP node (TIP for AI Agents
1.11, Section 23.2 item 17): a fresh biometric, one notice with target all,
sent to every site the client knows and to the issuer's live responder,
registered on TIP, then a key change. A site the client does not know stops
through live status; every site stops through the key change."""

import time

import pytest

import live_status as ls
import seal_anchor as sa
import stop_notice as sn
import tip_agentic as ta
import tip_approval as tap
from test_seal_anchor import commit, node  # noqa: F401  (module fixture)
from test_tip_node import Hospital, post, pytestmark  # noqa: F401

NOTES = "https://ward.example/notes/"


def now():
    return int(time.time() * 1000)


def site(h, origin, responder):
    key = ta.Signer.generate()
    gw = ta.SiteGateway(key, f"tip://id/US-{ta.shake256(origin)[:16]}", h.directory, now, profile="interim")
    gw.store[NOTES + "n1"] = b"synthetic note"
    responder.site_keys[origin] = key.public_key_hex
    gw.live_check = ls.LiveCheck(key, origin, lambda uri, r: responder.answer(r))
    return gw


def test_emergency_stop_reaches_known_sites_unknown_sites_and_ends_with_a_key_change(node):
    h = Hospital(node)
    device = tap.Authenticator()
    responder = ls.Responder(ta.Signer.generate(), "operator-live", "https://live.example/h", now)
    known, unknown = site(h, "https://a.example", responder), site(h, "https://b.example", responder)
    desk = sn.StopDesk(known, "https://a.example")
    agent = ta.Signer.generate()
    t = now()
    fields = {"profile": "interim", "issuer_epoch": 0, "max_status_age": 60, "on_status_unavailable": "refuse",
              "live": ls.live_field(responder, max_age=120)}
    m = ta.issue_delegation(h.signer, h.tip, agent.public_key_hex, ta.make_scope(["edit"], [NOTES]),
                            t - 1000, t + 3_600_000, issued_at=t, profile_fields=fields)
    responder.register(m)

    def edit(gw):
        base = gw.store[NOTES + "n1"]
        req = ta.make_request(agent, [ta.record_id(m)], "edit", NOTES + "n1", now(), content=b"x" + base, base=base)
        return gw.submit(req, [m], content=b"x" + base)["receipt"]["body"]

    assert edit(known)["decision"] == "committed" and edit(unknown)["decision"] == "committed"

    # Without a fresh user-verified assertion the client will not sign.
    device.user_verified = False
    with pytest.raises(PermissionError):
        sn.client_emergency_stop(h.signer, h.tip, ["https://a.example"], now(), device, device.public_key_pem)
    device.user_verified = True
    notice = sn.client_emergency_stop(h.signer, h.tip, ["https://a.example"], now(), device, device.public_key_pem)

    # Sent to the site the client knows, and to the issuer's live responder.
    assert sn.accept_ack(desk.receive(notice), notice, "https://a.example", [known.signer.public_key_hex])
    r = edit(known)
    assert r["decision"] == "rejected" and r["reason"].startswith("stopped:")
    assert edit(unknown)["decision"] == "committed"      # not reached yet
    assert responder.receive_stop(notice, h.directory) == 1
    # The site the client does not know stops through live status.
    r = edit(unknown)
    assert r["decision"] == "rejected" and r["reason"].startswith("live_stopped")

    # Registered on TIP, to fix when it existed.
    owner = type("O", (), {"sign_register": lambda self, text: post(f"{node}/_harness/sign-content", {
        "tip_id": h.tip, "seed_hex": h.seed.hex(), "content": text, "origin_code": "AG"})})()
    a = sa.register_digest(node, sn.registration_digest(notice), owner.sign_register)
    commit(node)
    assert sa.read_digest_anchor(node, sn.registration_digest(notice), a["ctid"], h.tip)[0]

    # Optional key change: every mandate signed with the old key ends, at any
    # site, even one that never heard of the stop or the responder.
    third = ta.SiteGateway(ta.Signer.generate(), "tip://id/US-third", h.directory, now)
    third.store[NOTES + "n1"] = b"synthetic note"
    h.rotate(bytes([77]) * 32)
    assert h.directory.sync()
    r = edit(third)
    assert r["decision"] == "rejected"


def test_item_17_a_client_never_signs_a_time_ahead_of_its_clock():
    owner = ta.Signer.generate()
    owner_id = ta.tip_id("IN", owner.public_key_hex)
    t = 1_800_000_000_000
    clock = lambda: t
    import tip_approval
    device = tip_approval.Authenticator()
    with pytest.raises(ValueError):
        sn.client_emergency_stop(owner, owner_id, ["https://a.example"], t + sn.CLIENT_MAX_SKEW_MS + 1,
                                 device, device.public_key_pem, clock=clock)
    ok = sn.client_emergency_stop(owner, owner_id, ["https://a.example"], t + sn.CLIENT_MAX_SKEW_MS,
                                  device, device.public_key_pem, clock=clock)
    assert ok["body"]["at"] == t + sn.CLIENT_MAX_SKEW_MS
    with pytest.raises(ValueError):
        sn.issue_stop(owner, owner_id, ["https://a.example"], {"all": True}, t + 400_000, now_ms=t)
    with pytest.raises(ValueError):
        sn.emergency_stop(owner, owner_id, ["https://a.example"], t + 400_000, now_ms=t)
