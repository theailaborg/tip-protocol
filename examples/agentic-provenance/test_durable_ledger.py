"""The durable shared limit: same rules, kept across restarts, crashes and
processes. Synthetic data only."""

import multiprocessing as mp
import os
import sqlite3
import subprocess
import sys
import textwrap

import pytest

import tip_agentic as ta
from durable_ledger import DurableSharedLimitLedger
from shared_ledger import LedgerLink, verify_ledger_checkpoint

T0 = 1_800_000_000_000
HOUR = 3_600_000
HERE = os.path.dirname(os.path.abspath(__file__))
SEED = bytes(range(96, 128))  # test key only


def open_ledger(path, **kw):
    return DurableSharedLimitLedger(str(path), ta.Signer.from_seed(SEED), "tip://id/IN-ledger0000000000",
                                    lambda: T0, **kw)


def test_same_rules_as_the_in_memory_ledger(tmp_path):
    led = open_ledger(tmp_path / "l.db")
    led.ensure_limit("batch", 2, "people")
    a = led.reserve("batch", 1, subject="p1")
    led.commit(a["token"])
    again = led.reserve("batch", 1, subject="p1")          # already counted: costs nothing
    assert again["amount"] == 0
    led.commit(again["token"])
    b = led.reserve("batch", 1, subject="p2")
    led.release(b["token"])                                  # the action did not happen
    led.commit(led.reserve("batch", 1, subject="p3")["token"])
    with pytest.raises(ta.LimitExceeded):
        led.reserve("batch", 1, subject="p4")
    s = led.state("batch")
    assert (s["consumed"], s["reserved"], s["available"]) == (2, 0, 0)
    with pytest.raises(ValueError):
        led.ensure_limit("batch", 5, "people")               # a new Mandate cannot reset the total


def test_state_survives_a_restart(tmp_path):
    led = open_ledger(tmp_path / "l.db")
    led.ensure_limit("batch", 4, "people")
    for p in ("p1", "p2", "p3"):
        led.commit(led.reserve("batch", 1, subject=p)["token"])
    held = led.reserve("batch", 1, subject="p4")             # reserved, then the process stops
    led.close()

    led = open_ledger(tmp_path / "l.db")
    s = led.state("batch")
    assert (s["consumed"], s["reserved"], s["available"]) == (3, 1, 0)
    assert led.open_reservations("batch") == [held["token"]]
    with pytest.raises(ta.LimitExceeded):                    # the held unit is not handed out again
        led.reserve("batch", 1, subject="p5")
    led.release(held["token"])
    assert led.state("batch")["available"] == 1


@pytest.mark.parametrize("step", ["reserve", "commit", "take_lease", "settle_lease"])
def test_a_crash_before_commit_leaves_the_ledger_as_it_was(tmp_path, step):
    path = tmp_path / "l.db"
    led = open_ledger(path)
    led.ensure_limit("batch", 4, "people")
    led.commit(led.reserve("batch", 1, subject="p1")["token"])
    token = led.reserve("batch", 1, subject="p2")["token"]
    lease = led.take_lease("batch", "site-b", 1, T0 + HOUR)
    led.close()
    before = sqlite3.connect(path).execute("SELECT reserved, consumed, leased, seq FROM limits").fetchone()

    # A separate process starts the step and dies inside the transaction.
    script = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {HERE!r})
        import tip_agentic as ta
        from durable_ledger import DurableSharedLimitLedger
        def die(step):
            if step == {step!r}:
                os._exit(9)
        led = DurableSharedLimitLedger({str(path)!r}, ta.Signer.from_seed({SEED!r}),
                                       "tip://id/IN-ledger0000000000", lambda: {T0}, _before_commit=die)
        step = {step!r}
        if step == "reserve":
            led.reserve("batch", 1, subject="p3")
        elif step == "commit":
            led.commit({token!r})
        elif step == "take_lease":
            led.take_lease("batch", "site-c", 1, {T0 + HOUR})
        else:
            led.settle_lease({ta.record_id(lease)!r}, "site-b", 1, ["p9"])
        os._exit(0)
    """)
    run = subprocess.run([sys.executable, "-c", script], capture_output=True, timeout=60)
    assert run.returncode == 9, run.stderr.decode()

    led = open_ledger(path)
    after = led._db.execute("SELECT reserved, consumed, leased, seq FROM limits").fetchone()
    assert after == before                                   # nothing half-written
    s = led.state("batch")
    assert s["reserved"] + s["consumed"] + s["leased"] <= s["total"]
    assert led.open_reservations("batch") == [token]


def _race(path, subject, out):
    led = open_ledger(path)
    try:
        led.commit(led.reserve("batch", 1, subject=subject)["token"])
        out.put("ok")
    except ta.LimitExceeded:
        out.put("refused")


def test_processes_racing_for_the_last_units_never_exceed_the_total(tmp_path):
    path = tmp_path / "l.db"
    led = open_ledger(path)
    led.ensure_limit("batch", 5, "people")
    led.close()
    ctx = mp.get_context("spawn")
    out = ctx.Queue()
    procs = [ctx.Process(target=_race, args=(str(path), f"p{i}", out)) for i in range(12)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
    results = sorted(out.get(timeout=5) for _ in procs)
    assert results.count("ok") == 5 and results.count("refused") == 7
    s = open_ledger(path).state("batch")
    assert (s["consumed"], s["reserved"], s["available"]) == (5, 0, 0)


def test_the_table_itself_refuses_a_row_that_breaks_the_rule(tmp_path):
    path = tmp_path / "l.db"
    led = open_ledger(path)
    led.ensure_limit("batch", 3, "people")
    with pytest.raises(sqlite3.IntegrityError):
        led._db.execute("UPDATE limits SET consumed = 4 WHERE id = 'batch'")
    with pytest.raises(sqlite3.IntegrityError):
        led._db.execute("UPDATE limits SET leased = -1 WHERE id = 'batch'")


def test_leases_and_signed_checkpoints_work_the_same(tmp_path):
    led = open_ledger(tmp_path / "l.db")
    led.ensure_limit("batch", 4, "people")
    lease = led.take_lease("batch", "site-b", 2, T0 + HOUR)
    with pytest.raises(ta.LimitExceeded):
        led.take_lease("batch", "site-c", 3, T0 + HOUR)
    assert led.settle_lease(ta.record_id(lease), "site-b", 1, ["p7"]) == 1
    with pytest.raises(ValueError):
        led.settle_lease(ta.record_id(lease), "site-b", 1)
    directory = ta.IdentityDirectory()
    directory.register("tip://id/IN-ledger0000000000", led.signer.public_key_hex)
    assert verify_ledger_checkpoint(led.checkpoint("batch"), directory).status == ta.VALID


def test_two_hospital_sites_share_one_durable_limit_across_a_restart(tmp_path):
    """The gateways use the durable ledger through the same LedgerLink as the
    in-memory one: a cap of 2 patients holds across two sites and a restart."""
    now = [T0]
    directory = ta.IdentityDirectory()
    principal = ta.Signer.generate()
    tip = ta.tip_id("IN", principal.public_key_hex)
    directory.register(tip, principal.public_key_hex)
    ledger_signer = ta.Signer.from_seed(SEED)
    directory.register("tip://id/IN-ledger0000000000", ledger_signer.public_key_hex)

    def ledger():
        return DurableSharedLimitLedger(str(tmp_path / "l.db"), ledger_signer,
                                        "tip://id/IN-ledger0000000000", lambda: now[0])

    def site(led):
        s = ta.Signer.generate()
        sid = ta.tip_id("IN", s.public_key_hex)
        directory.register(sid, s.public_key_hex)
        gw = ta.SiteGateway(s, sid, directory, lambda: now[0], shared_ledger=LedgerLink(led, sid))
        for p in range(1, 4):
            r = f"https://hospital.example/patients/p{p}/summary"
            gw.store[r] = b"synthetic"
            gw.subject_of[r] = ta.shake256(f"salt|patient-{p}")
        return gw

    agent = ta.Signer.generate()
    mandate = ta.issue_delegation(principal, tip, agent.public_key_hex,
                                  ta.make_scope(["read"], ["https://hospital.example/patients/"]),
                                  T0 - HOUR, T0 + HOUR,
                                  exposure={"id": "claims-batch", "purpose": "claims", "max_subjects": 2})

    def read(gw, p):
        now[0] += 1000
        req = ta.make_request(agent, [ta.record_id(mandate)], "read",
                              f"https://hospital.example/patients/p{p}/summary", now[0], purpose="claims")
        return gw.submit(req, [mandate])["receipt"]["body"]["decision"]

    led = ledger()
    north, south = site(led), site(led)
    assert read(north, 1) == "committed"
    assert read(south, 2) == "committed"
    led.close()
    south = site(ledger())                                   # the ledger process restarted
    assert read(south, 3) == "rejected"
    assert read(south, 1) == "committed"                     # already counted, still allowed
