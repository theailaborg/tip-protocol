"""Stop notices and the emergency stop (TIP for AI Agents 1.11, Section 23.2 items 7 and 17)."""

import pytest

import rfc9162
import stop_notice as sn
import tip_agentic as ta

URL = "https://records.example/"


class World:
    def __init__(self):
        self.now = [1_800_000_000_000]
        self.d = ta.IdentityDirectory()
        self.owner, self.oid = self.person()
        self.other, self.other_id = self.person()
        self.sites = {}

    def person(self):
        s = ta.Signer.generate()
        i = ta.tip_id("IN", s.public_key_hex)
        self.d.register(i, s.public_key_hex)
        return s, i

    def site(self, origin):
        s, i = self.person()
        gw = ta.SiteGateway(s, i, self.d, lambda: self.now[0], stop_uri=origin + "/.well-known/tip-stop")
        gw.store[URL + "doc"] = b"synthetic record"
        desk = sn.StopDesk(gw, origin)
        self.sites[origin] = desk
        return desk

    def mandate(self, issuer, issuer_id, agent, issued_at=None):
        t = self.now[0] if issued_at is None else issued_at
        return ta.issue_delegation(issuer, issuer_id, agent.public_key_hex, ta.make_scope(["read"], [URL]),
                                   t - 1000, t + 3_600_000, issued_at=t)

    def read(self, desk, agent, m):
        self.now[0] += 1000
        req = ta.make_request(agent, [ta.record_id(m)], "read", URL + "doc", self.now[0])
        return desk.gateway.submit(req, [m])["receipt"]["body"]


def decision(r):
    return r["decision"], r["reason"]


def test_a_stopped_mandate_is_refused_and_others_carry_on():
    w = World()
    desk = w.site("https://a.example")
    a1, a2 = ta.Signer.generate(), ta.Signer.generate()
    m1, m2 = w.mandate(w.owner, w.oid, a1), w.mandate(w.owner, w.oid, a2)
    assert w.read(desk, a1, m1)["decision"] == "committed"
    notice = sn.issue_stop(w.owner, w.oid, ["https://a.example"], {"mandate_id": ta.record_id(m1)}, w.now[0])
    size_before = len(desk.log)
    ack = desk.receive(notice)
    assert sn.accept_ack(ack, notice, "https://a.example", [desk.gateway.signer.public_key_hex])
    assert ack["body"]["log_size"] == 1 and len(desk.log) == size_before + 2  # the receipt, then the ack
    r = w.read(desk, a1, m1)
    assert r["decision"] == "rejected" and r["reason"].startswith("stopped:")
    assert w.read(desk, a2, m2)["decision"] == "committed"


def test_the_ack_is_provable_in_the_receipt_log():
    w = World()
    desk = w.site("https://a.example")
    a = ta.Signer.generate()
    m = w.mandate(w.owner, w.oid, a)
    for _ in range(3):
        w.read(desk, a, m)
    ack = desk.receive(sn.issue_stop(w.owner, w.oid, ["https://a.example"], {"all": True}, w.now[0]))
    i = ack["body"]["log_size"]       # the ack sits right after the log it names
    leaf = bytes.fromhex(ta.record_id(ack))
    assert rfc9162.verify_inclusion("shake256", leaf, i, len(desk.log), desk.log.inclusion_proof(i), desk.log.head())
    assert desk.log.root(i).hex() == ack["body"]["log_root"]


@pytest.mark.parametrize("case", ["audience", "signature", "future", "old", "replay", "media", "engagement", "two_targets"])
def test_the_site_refuses_bad_notices(case):
    w = World()
    desk = w.site("https://a.example")
    at = w.now[0]
    origins = ["https://b.example"] if case == "audience" else ["https://a.example"]
    if case == "future":
        at += desk.gateway.max_skew_ms + 1
    if case == "old":
        at -= sn.DAY_MS + 1
    target = {"engagement": "ctid-1"} if case == "engagement" else {"all": True}
    notice = sn.issue_stop(w.owner, w.oid, origins, target, at)
    if case == "signature":
        notice = {"body": {**notice["body"], "signer": w.other_id}, "sig": notice["sig"]}
    if case == "two_targets":
        notice = w.owner.sign_body({**notice["body"], "target": {"all": True, "agent_key": "ab"}})
    expected = {"audience": "wrong_audience", "signature": "bad_signature", "future": "stale", "old": "stale",
                "replay": "replayed", "media": "unsupported_media_type", "engagement": "target_unsupported",
                "two_targets": "malformed"}[case]
    if case == "replay":
        desk.receive(notice)
    with pytest.raises(sn.StopRefused) as e:
        desk.receive(notice, "application/json" if case == "media" else sn.MEDIA_TYPE)
    assert e.value.code == expected


def test_only_the_issuer_can_stop_and_the_cutoff_holds():
    w = World()
    desk = w.site("https://a.example")
    a = ta.Signer.generate()
    m = w.mandate(w.owner, w.oid, a)
    # Someone else's valid stop with target all covers only their own mandates.
    desk.receive(sn.issue_stop(w.other, w.other_id, ["https://a.example"], {"all": True}, w.now[0]))
    assert w.read(desk, a, m)["decision"] == "committed"
    # The owner stops this agent key; a mandate issued after the cutoff is not covered.
    desk.receive(sn.issue_stop(w.owner, w.oid, ["https://a.example"], {"agent_key": a.public_key_hex}, w.now[0]))
    assert w.read(desk, a, m)["decision"] == "rejected"
    later = w.mandate(w.owner, w.oid, a, issued_at=w.now[0] + desk.gateway.max_skew_ms + 10_000)
    w.now[0] += desk.gateway.max_skew_ms + 10_000
    assert w.read(desk, a, later)["decision"] == "committed"


def test_the_client_repeats_each_minute_until_acknowledged():
    w = World()
    a_desk, b_desk = w.site("https://a.example"), w.site("https://b.example")
    up = {"b": False}

    def post_b(notice, media):
        if not up["b"]:
            raise ConnectionError("down")
        return b_desk.receive(notice, media)

    def post_forged(notice, media):      # an ack signed by some other key
        return w.other.sign_body({**a_desk.receive(notice, media)["body"], "receipt_key": w.other.public_key_hex})

    notice = sn.emergency_stop(w.owner, w.oid, ["https://a.example", "https://b.example"], w.now[0])
    sender = sn.StopSender(notice, {
        "https://a.example": (post_forged, [a_desk.gateway.signer.public_key_hex]),
        "https://b.example": (post_b, [b_desk.gateway.signer.public_key_hex])},
        lambda: w.now[0], until=w.now[0] + 3_600_000)
    sender.tick()
    assert sender.status() == {"https://a.example": "not yet", "https://b.example": "not yet"}
    w.now[0] += 30_000
    sender.tick()                         # under a minute: no new attempt
    assert len(sender.attempts["https://b.example"]) == 1
    up["b"] = True
    w.now[0] += 30_000
    sender.tick()
    assert sender.status()["https://b.example"] == "acknowledged"
    assert sender.status()["https://a.example"] == "not yet"   # the forged ack was not accepted
    assert len(sender.attempts["https://a.example"]) == 2


def test_emergency_stop_reaches_every_site_and_the_agent_signer():
    w = World()
    desks = [w.site(o) for o in ("https://a.example", "https://b.example")]
    a, b = ta.Signer.generate(), ta.Signer.generate()
    mine, theirs = w.mandate(w.owner, w.oid, a), w.mandate(w.other, w.other_id, b)
    notice = sn.emergency_stop(w.owner, w.oid, ["https://a.example", "https://b.example"], w.now[0])
    assert notice["body"]["target"] == {"all": True} and "stop_all" not in str(notice["body"])
    for desk in desks:
        desk.receive(notice)
        assert w.read(desk, a, mine)["decision"] == "rejected"
        assert w.read(desk, b, theirs)["decision"] == "committed"
    assert sn.signer_must_refuse(notice, mine, w.d) and not sn.signer_must_refuse(notice, theirs, w.d)
    assert sn.registration_digest(notice) == ta.record_id(notice)
