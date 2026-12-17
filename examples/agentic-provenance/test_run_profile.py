"""Agent runs under the interim profile (TIP for AI Agents 1.11, Section 10.9,
Section 13.12, Section 23.2 item 14). Synthetic data only."""

import pytest

import interim_profile as ip
import rfc9162
import run_profile as rp
import stop_notice as sn
import tip_agentic as ta

T0 = 1_800_000_000_000
MIN = 60_000
HOUR = 60 * MIN
DOCS = "https://lab.example/results/"
ORIGIN = "https://lab.example"
INTERIM = {"profile": "interim", "issuer_epoch": 0, "max_status_age": 120, "on_status_unavailable": "refuse"}


class Lab:
    def __init__(self):
        self.now = T0
        self.d = ta.IdentityDirectory()
        self.owner, self.owner_id = self.person()
        self.other, self.other_id = self.person()
        self.launcher_owner, self.launcher_id = self.person()
        site, self.site_id = self.person()
        self.gw = ta.SiteGateway(site, self.site_id, self.d, lambda: self.now, profile="interim")
        self.gw.store[DOCS + "r1"] = b"synthetic result"
        self.launcher = rp.Launcher(ta.Signer.generate(), self.launcher_id, "https://runs.example", lambda: self.now)
        # The launcher key as an interim key record with use launcher would give it.
        self.desk = rp.RunDesk(self.gw, ORIGIN, {rp.thumbprint(self.launcher.key.public_key_hex): self.launcher_id})
        self.agent = ta.Signer.generate()

    def person(self):
        s = ta.Signer.generate()
        i = ta.tip_id("IN", s.public_key_hex)
        self.d.register(i, s.public_key_hex)
        return s, i

    def mandate(self, run_fields=None, actions=("read",), parent=None, issuer=None, subject=None, depth=0):
        signer, ident = issuer or (self.owner, self.owner_id)
        f = {**INTERIM, "max_depth": depth, **({"launchers": [self.launcher_id], "triggers": ["manual"]}
                                                if run_fields is None else run_fields)}
        return ta.issue_delegation(signer, ident, (subject or self.agent).public_key_hex,
                                   ta.make_scope(actions, [DOCS]), self.now, self.now + HOUR, parent=parent,
                                   issued_at=self.now, profile_fields=f)

    def start(self, chain, kind="manual", initiator=None, parent_run=None, agent=None, expires=2 * HOUR):
        signer, ident = initiator or (self.owner, self.owner_id)
        req = rp.run_request(signer, ident, trigger={"kind": kind, "source": ident}, launcher=self.launcher_id,
                             agent_key=(agent or self.agent).public_key_hex, root=chain[0], mandate=chain[-1],
                             issued_at=self.now, expires=self.now + expires, input_data=b"synthetic job",
                             parent_run=parent_run)
        adm = self.launcher.admit(req, chain, self.d)
        self.desk.preflight(admissions=[adm], requests=[req])
        return adm

    def read(self, chain, ref, agent=None):
        self.now += 1000
        req = ta.make_request(agent or self.agent, [ta.record_id(m) for m in chain], "read", DOCS + "r1", self.now,
                              run_ref=ref)
        self.last = self.gw.submit(req, chain)
        return self.last["receipt"]["body"], req


def test_an_admitted_run_reads_and_the_receipt_is_run_bound():
    lab = Lab()
    m = lab.mandate()
    adm = lab.start([m])
    assert adm["body"]["decision"] == "admit" and adm["body"]["run_id"].startswith("run:")
    assert len(adm["body"]["run_id"]) == 36 and adm["body"]["deadline"] <= m["body"]["issued_at"] + 24 * HOUR
    r, req = lab.read([m], lab.launcher.run_ref(adm["body"]["run_id"]))
    assert r["decision"] == "committed", r["reason"]
    assert r["run_ref"]["run_id"] == adm["body"]["run_id"] and r["trigger_seen"] == "verified"
    v = ip.verify(ta.evidence_bundle(req, lab.last, [m]), lab.d)
    assert v["result"] == "indeterminate" and "run_bound" in v["qualifiers"]
    assert lab.gw.endpoint_definition()["run_profile"] == "interim"
    # Without the run request the site can only say the launcher stated the trigger.
    lab.desk.requests.clear()
    lab.desk.generation.clear()
    r, _ = lab.read([m], lab.launcher.run_ref(adm["body"]["run_id"]))
    assert r["trigger_seen"] == "launcher_stated"


def test_run_refusals_at_the_site():
    lab = Lab()
    m = lab.mandate()
    r, _ = lab.read([m], None)
    assert r["reason"].startswith("run_required")
    plain = lab.mandate(run_fields={})
    adm = lab.start([m])
    ref = lab.launcher.run_ref(adm["body"]["run_id"])
    assert lab.read([plain], ref)[0]["reason"].startswith("launcher_not_allowed")
    assert lab.read([m], {**ref, "adm": "00" * 32})[0]["reason"].startswith("run_unknown")
    other_agent = ta.Signer.generate()
    m2 = lab.mandate(subject=other_agent)
    assert lab.read([m2], ref, agent=other_agent)[0]["reason"].startswith("run_unknown")
    # A launcher the mandate does not name.
    stranger = rp.Launcher(ta.Signer.generate(), lab.other_id, "https://x.example", lambda: lab.now)
    lab.desk.launcher_keys[rp.thumbprint(stranger.key.public_key_hex)] = lab.other_id
    req = rp.run_request(lab.owner, lab.owner_id, trigger={"kind": "manual", "source": lab.owner_id},
                         launcher=lab.other_id, agent_key=lab.agent.public_key_hex, root=m, mandate=m,
                         issued_at=lab.now, expires=lab.now + HOUR)
    sadm = stranger.admit(req, [m], lab.d)
    assert sadm["body"]["decision"] == "refuse" and sadm["body"]["reason"] == "launcher_not_allowed"
    # A generation that goes back, then a generation with no launcher event.
    lab.launcher.event(adm["body"]["run_id"], "started")
    ev = lab.launcher.event(adm["body"]["run_id"], "resumed")
    lab.desk.preflight(events=[ev])
    assert lab.read([m], lab.launcher.run_ref(adm["body"]["run_id"]))[0]["decision"] == "committed"
    assert lab.read([m], ref)[0]["reason"] == "run_stale_generation"
    assert lab.read([m], {**ref, "gen": 5})[0]["reason"].startswith("run_unknown")
    # After the run's deadline (here the run request's own expiry, inside the mandate's).
    short = lab.start([m], expires=10 * MIN)
    assert short["body"]["deadline"] == lab.now + 10 * MIN
    lab.now = short["body"]["deadline"] + 1
    assert lab.read([m], lab.launcher.run_ref(short["body"]["run_id"]))[0]["reason"] == "run_expired"


def test_triggers_initiators_max_runs_and_child_runs():
    lab = Lab()
    m = lab.mandate()
    assert lab.start([m], kind="schedule")["body"]["reason"] == "trigger_not_allowed"
    assert lab.start([m], initiator=(lab.other, lab.other_id))["body"]["decision"] == "refuse"
    capped = lab.mandate(run_fields={"launchers": [lab.launcher_id], "triggers": ["manual"],
                                     "max_runs": {"window_seconds": 3600, "value": 2}})
    assert [lab.start([capped])["body"]["decision"] for _ in range(3)] == ["admit", "admit", "refuse"]
    assert ip.chain_problem([lab.mandate(run_fields={"triggers": ["manual"]})], "read")[0] == "interim_not_allowed"
    # A child run needs a sub-mandate under a root whose max_depth is above 0.
    helper = ta.Signer.generate()
    root = lab.mandate(run_fields={"launchers": [lab.launcher_id], "triggers": ["manual", "parent"]}, depth=1)
    parent = lab.start([root])
    child_m = lab.mandate(run_fields={"launchers": [lab.launcher_id], "triggers": ["parent"]}, parent=ta.record_id(root),
                          issuer=(lab.agent, ta.agent_id(lab.agent.public_key_hex)), subject=helper)
    child = lab.start([root, child_m], kind="parent", parent_run=parent["body"]["run_id"], agent=helper)
    assert child["body"]["decision"] == "admit" and child["body"]["ancestors"] == [parent["body"]["run_id"]]
    assert lab.start([root], kind="parent", parent_run=parent["body"]["run_id"])["body"]["decision"] == "refuse"


def test_a_run_stop_covers_the_run_and_its_children_and_can_arrive_first():
    lab = Lab()
    helper = ta.Signer.generate()
    root = lab.mandate(run_fields={"launchers": [lab.launcher_id], "triggers": ["manual", "parent"]}, depth=1)
    parent = lab.start([root])
    child_m = lab.mandate(run_fields={"launchers": [lab.launcher_id], "triggers": ["parent"]}, parent=ta.record_id(root),
                          issuer=(lab.agent, ta.agent_id(lab.agent.public_key_hex)), subject=helper)
    child = lab.start([root, child_m], kind="parent", parent_run=parent["body"]["run_id"], agent=helper)
    stop = rp.run_stop(lab.owner, lab.owner_id, parent["body"]["run_id"], root, [ORIGIN], lab.now)
    ack = lab.desk.receive_stop(stop)
    assert ack["body"]["status"] == "applied" and ta._verify_record(ack, "receipt_key")
    lab.launcher.record_ack(ack)
    assert lab.read([root], lab.launcher.run_ref(parent["body"]["run_id"]))[0]["reason"] == "run_stopped"
    assert lab.read([root, child_m], lab.launcher.run_ref(child["body"]["run_id"]), agent=helper)[0]["reason"] == \
        "run_stopped"
    with pytest.raises(sn.StopRefused):
        lab.desk.receive_stop(stop)                            # replayed
    # A stop that arrives before the admission is applied when it arrives.
    lab2 = Lab()
    m = lab2.mandate()
    req = rp.run_request(lab2.owner, lab2.owner_id, trigger={"kind": "manual", "source": lab2.owner_id},
                         launcher=lab2.launcher_id, agent_key=lab2.agent.public_key_hex, root=m, mandate=m,
                         issued_at=lab2.now, expires=lab2.now + HOUR)
    adm = lab2.launcher.admit(req, [m], lab2.d)
    early = rp.run_stop(lab2.owner, lab2.owner_id, adm["body"]["run_id"], m, [ORIGIN], lab2.now)
    assert lab2.desk.receive_stop(early)["body"]["status"] == "pending_admission"
    lab2.desk.preflight(admissions=[adm])
    assert lab2.read([m], lab2.launcher.run_ref(adm["body"]["run_id"]))[0]["reason"] == "run_stopped"
    with pytest.raises(sn.StopRefused):
        lab2.desk.receive_stop(rp.run_stop(lab2.owner, lab2.owner_id, "run:x", m, ["https://elsewhere.example"],
                                           lab2.now))


def test_the_run_log_is_sealed_by_the_launcher_and_proves_every_admission():
    lab = Lab()
    m = lab.mandate()
    adms = [lab.start([m]) for _ in range(3)]
    lab.launcher.event(adms[0]["body"]["run_id"], "completed")
    s1 = lab.launcher.seal()
    lab.start([m])
    s2 = lab.launcher.seal()
    proof = [p.hex() for p in lab.launcher.log.consistency_proof(s1["body"]["size"], s2["body"]["size"])]
    assert rfc9162.verify_seal_chain([s1, s2], [[], proof]) == (True, "")
    for a in adms:
        i = a["body"]["log_index"]
        assert rfc9162.verify_inclusion("shake256", bytes.fromhex(ta.record_id(a)), i, s2["body"]["size"],
                                        lab.launcher.log.inclusion_proof(i, s2["body"]["size"]),
                                        bytes.fromhex(s2["body"]["root"]))
