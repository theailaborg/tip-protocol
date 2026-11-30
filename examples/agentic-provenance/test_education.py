"""Education scenarios E1 to E6, all synthetic.

Each test follows one template in the research report "Education and pending
checks" (our design, scaled down so tests stay fast). Names, numbers, dates
and identifiers are invented; the real cases each scenario reflects are named
in the README's Education section.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

import json

import pytest

import tip_agentic as ta
from shared_ledger import LedgerLink, SharedLimitLedger

T0 = 1_800_000_000_000   # 15 Jan 2027, 08:00 UTC
MINUTE = 60_000
HOUR = 60 * MINUTE
DAY = 24 * HOUR


def identity(directory, role=None):
    signer = ta.Signer.generate()
    ident = ta.tip_id("IN", signer.public_key_hex)
    directory.register(ident, signer.public_key_hex, role=role)
    return signer, ident


def decision(outcome):
    body = outcome["receipt"]["body"]
    return body["decision"], body["reason"]


def refused(outcome, text):
    d, reason = decision(outcome)
    return d == "rejected" and text in reason


class Campus:
    """One institution (principal), one records system (site) and a clock."""

    def __init__(self, **gateway_options):
        self.now = T0
        self.directory = ta.IdentityDirectory()
        self.institution, self.institution_id = identity(self.directory, "principal")
        self.site, self.site_id = identity(self.directory, "site")
        self.gw = ta.SiteGateway(self.site, self.site_id, self.directory, lambda: self.now, **gateway_options)

    def mandate(self, agent, actions, resources, hours=8, **kw):
        return ta.issue_delegation(self.institution, self.institution_id, agent.public_key_hex,
                                   ta.make_scope(actions, resources), self.now - 1, self.now + hours * HOUR, **kw)

    def verify(self, request, outcome, mandate, **kw):
        return ta.verify_evidence(ta.evidence_bundle(request, outcome, [mandate], **kw), self.directory).status


# --- E1: three agents, one scholarship cycle --------------------------------

APAAR = "https://records.example/apaar/"
SCHOLARSHIP = "verify eligibility for Scholarship X, cycle 2027-28"


def scholarship():
    c = Campus()
    for n in range(1, 13):  # 12 synthetic students, each a pseudonymous credit record
        resource = f"{APAAR}s{n:02d}/credits"
        c.gw.store[resource] = f"synthetic credit record {n}".encode()
        c.gw.subject_of[resource] = ta.shake256(f"scheme-salt|student-{n}")
    exposure = {"id": "scholarship-x-2027-28", "purpose": SCHOLARSHIP, "max_subjects": 5}  # 5,000 scaled
    agents = [ta.Signer.generate() for _ in range(3)]  # income vendor, eligibility bot, document fetcher
    mandates = [c.mandate(a, ["read"], [APAAR], exposure=dict(exposure)) for a in agents]
    return c, agents, mandates


def read_student(c, agent, mandate, n, purpose=SCHOLARSHIP):
    req = ta.make_request(agent, [ta.record_id(mandate)], "read", f"{APAAR}s{n:02d}/credits", c.now,
                          purpose=purpose)
    return req, c.gw.submit(req, [mandate])


def test_e1_three_agents_in_scope_cannot_together_read_more_students_than_approved():
    c, agents, mandates = scholarship()
    plan = [(0, 1), (0, 2), (1, 2), (1, 3), (1, 4), (2, 5)]  # B re-reads a student A already read
    for agent, student in plan:
        assert decision(read_student(c, agents[agent], mandates[agent], student)[1])[0] == "committed"
    req, out = read_student(c, agents[2], mandates[2], 6)  # C's own Mandate allows it; the total does not
    assert refused(out, "data-subject limit")
    assert out["receipt"]["body"]["exposure"]["subjects_before"] == 5  # distinct students, not 6 reads
    assert c.verify(req, out, mandates[2]) == ta.VALID  # the refusal itself is signed evidence
    assert "s06" not in ta.canonical_json(out["receipt"]["body"])  # student paths never in the log


def test_e1_reusing_records_for_another_purpose_is_refused():
    c, agents, mandates = scholarship()
    read_student(c, agents[1], mandates[1], 1)
    assert refused(read_student(c, agents[1], mandates[1], 1, purpose="alumni outreach")[1], "purpose")


# --- E2: vendor support access, one district, one window --------------------

DISTRICT_07 = "https://sis.example/districts/07/"
DISTRICT_12 = "https://sis.example/districts/12/"


def support_ticket():
    c = Campus()
    for district in (DISTRICT_07, DISTRICT_12):
        for table in ("attendance", "students", "teachers"):
            c.gw.store[f"{district}{table}"] = f"synthetic {table} table".encode()
    engineer = ta.Signer.generate()
    # Ticket T-118: fix District 07's attendance import, two tables, a 4-hour window.
    ticket = c.mandate(engineer, ["read", "edit"], [DISTRICT_07 + "attendance", DISTRICT_07 + "students"],
                       hours=4, purpose="ticket T-118: fix District 07 attendance import")
    return c, engineer, ticket


def support(c, engineer, ticket, resource):
    req = ta.make_request(engineer, [ta.record_id(ticket)], "read", resource, c.now,
                          purpose="ticket T-118: fix District 07 attendance import")
    return req, c.gw.submit(req, [ticket])


def test_e2_support_access_is_limited_to_the_ticket_district_and_tables():
    c, engineer, ticket = support_ticket()
    assert decision(support(c, engineer, ticket, DISTRICT_07 + "attendance")[1])[0] == "committed"
    assert refused(support(c, engineer, ticket, DISTRICT_07 + "teachers")[1], "outside the delegated scope")
    req, out = support(c, engineer, ticket, DISTRICT_12 + "students")
    assert refused(out, "outside the delegated scope")
    assert c.verify(req, out, ticket) == ta.VALID


def test_e2_access_after_the_window_or_after_revocation_is_refused():
    c, engineer, ticket = support_ticket()
    c.now += 5 * HOUR  # hour 5: the window has closed
    assert refused(support(c, engineer, ticket, DISTRICT_07 + "attendance")[1], "not valid at")
    c.now = T0 + HOUR
    # The engineer leaves; the vendor revokes the credential (the Illuminate case).
    revocation = ta.issue_revocation(c.institution, c.institution_id, ta.record_id(ticket), c.now)
    assert c.directory.publish_revocation(revocation, c.now)
    req, out = support(c, engineer, ticket, DISTRICT_07 + "attendance")
    assert refused(out, "revoked")
    assert c.verify(req, out, ticket) == ta.VALID


# --- E3: grade change after results day -------------------------------------

RESULTS = "https://exam.example/results/2026-s2/"


def results_day():
    c = Campus()
    for n in range(1, 4):
        c.gw.store[f"{RESULTS}S{n:02d}"] = b"grade=F"
    agent = ta.Signer.generate()  # "grade correction" agent with write access
    mandate = c.mandate(agent, ["grade_change"], [RESULTS], hours=24 * 30)
    controller, controller_id = identity(c.directory, "person")  # exam controller
    publication = T0 + 2 * HOUR  # results published; later changes need a second person
    deadline = ta.issue_deadline(c.site, c.site_id, ta.make_scope(["grade_change"], [RESULTS]), publication)
    assert c.directory.publish_deadline(deadline, T0)
    return c, agent, mandate, controller, controller_id, publication


def change_grade(c, agent, mandate, n, issued_at=None, approval=None):
    req = ta.make_request(agent, [ta.record_id(mandate)], "grade_change", f"{RESULTS}S{n:02d}",
                          c.now if issued_at is None else issued_at, content=b"grade=D", base=b"grade=F")
    return req, c.gw.submit(req, [mandate], content=b"grade=D", approval=approval)


def test_e3_before_the_deadline_a_grade_change_needs_no_second_person():
    c, agent, mandate, *_ = results_day()
    req, out = change_grade(c, agent, mandate, 1)
    assert decision(out)[0] == "committed"
    assert c.verify(req, out, mandate) == ta.VALID


def test_e3_after_the_deadline_it_needs_an_approval_by_a_person_who_is_not_the_agent():
    c, agent, mandate, controller, controller_id, publication = results_day()
    c.now = publication + 12 * DAY
    req, out = change_grade(c, agent, mandate, 2)
    assert refused(out, "needs a separately signed human approval after deadline")
    assert c.gw.store[f"{RESULTS}S02"] == b"grade=F"
    assert c.verify(req, out, mandate) == ta.VALID  # the refusal is signed and logged
    # The agent cannot approve itself, even with a person's identity on its key.
    self_id = ta.tip_id("IN", agent.public_key_hex)
    c.directory.register(self_id, agent.public_key_hex, role="person")
    req = ta.make_request(agent, [ta.record_id(mandate)], "grade_change", f"{RESULTS}S02", c.now,
                          content=b"grade=D", base=b"grade=F")
    own = ta.issue_approval(agent, self_id, req, c.now, c.now + HOUR)
    assert refused(c.gw.submit(req, [mandate], content=b"grade=D", approval=own), "cannot approve its own action")
    # A re-evaluation approved by the exam controller goes through, as a new dated change.
    req = ta.make_request(agent, [ta.record_id(mandate)], "grade_change", f"{RESULTS}S02", c.now,
                          content=b"grade=D", base=b"grade=F")
    approval = ta.issue_approval(controller, controller_id, req, c.now, c.now + HOUR)
    out = c.gw.submit(req, [mandate], content=b"grade=D", approval=approval)
    assert decision(out)[0] == "committed"
    assert c.verify(req, out, mandate, approval=approval) == ta.VALID
    assert c.verify(req, out, mandate) == ta.UNKNOWN  # approval withheld from the verifier


def test_e3_a_back_dated_request_is_judged_by_the_gateway_clock():
    c, agent, mandate, _, _, publication = results_day()
    c.now = publication + MINUTE  # arrives just after publication
    req, out = change_grade(c, agent, mandate, 3, issued_at=publication - 3 * MINUTE)  # says "before"
    assert refused(out, "after deadline")
    c.now = publication + 12 * DAY
    req, out = change_grade(c, agent, mandate, 3, issued_at=T0)  # claims a time 12 days earlier
    assert refused(out, "stale or future-dated")
    assert out["receipt"]["body"]["decided_at"] == c.now  # logged at the gateway's time
    assert c.verify(req, out, mandate) == ta.VALID


def test_e3_verifier_catches_a_site_that_committed_without_the_second_person():
    c, agent, mandate, _, _, publication = results_day()
    c.now = publication + DAY
    req = ta.make_request(agent, [ta.record_id(mandate)], "grade_change", f"{RESULTS}S01", c.now,
                          content=b"grade=D", base=b"grade=F")
    out = c.gw._record(req, req["body"], "committed", "", ta.content_hash(b"grade=F"),
                       ta.content_hash(b"grade=D"), c.now, extra={"output_hash": ta.content_hash(b"grade=D")})
    assert c.verify(req, out, mandate) == ta.INVALID
    # Only the site's own registered key can publish its deadline.
    stranger = ta.Signer.generate()
    forged = ta.issue_deadline(stranger, c.site_id, ta.make_scope(["grade_change"], [RESULTS]), T0)
    assert c.directory.publish_deadline(forged, T0) is None


# --- E4: back-dated certificate ----------------------------------------------

DEGREES = "https://registry.example/degrees/"
TOLERANCE = 5 * MINUTE


def registry():
    c = Campus(max_backdate_ms=TOLERANCE)
    registrar = ta.Signer.generate()
    mandate = c.mandate(registrar, ["issue_certificate"], [DEGREES], hours=24 * 365 * 5)
    return c, registrar, mandate


def certificate(student, issue_date):
    return ta.canonical_json({"student": student, "programme": "BSc (synthetic)", "issue_date": issue_date}).encode()


def issue(c, registrar, mandate, name, issue_date, reissue_of=None, document=None):
    document = document or certificate(name, issue_date)
    req = ta.make_request(registrar, [ta.record_id(mandate)], "issue_certificate", DEGREES + name, c.now,
                          content=document, claimed_at=issue_date, reissue_of=reissue_of)
    return req, c.gw.submit(req, [mandate], content=document)


def test_e4_certificate_dated_at_its_log_time_is_issued():
    c, registrar, mandate = registry()
    req, out = issue(c, registrar, mandate, "S20", c.now)
    assert decision(out)[0] == "committed"
    assert out["receipt"]["body"]["claimed_at"] == c.now
    assert c.verify(req, out, mandate) == ta.VALID


def test_e4_back_dated_certificate_is_refused():
    c, registrar, mandate = registry()
    four_years_earlier = c.now - 4 * 365 * DAY
    req, out = issue(c, registrar, mandate, "S21", four_years_earlier)
    assert refused(out, "back-dated")
    assert DEGREES + "S21" not in c.gw.store
    assert c.verify(req, out, mandate) == ta.VALID
    # The date inside the document must be the signed one: no second, older date.
    _, out = issue(c, registrar, mandate, "S21b", c.now, document=certificate("S21b", four_years_earlier))
    assert refused(out, "issue date differs")
    _, out = issue(c, registrar, mandate, "S21c", None, document=b"synthetic degree, no date")
    assert refused(out, "needs a claimed issue time")


def test_e4_legitimate_reissue_that_references_the_original_passes():
    c, registrar, mandate = registry()
    original_req, original = issue(c, registrar, mandate, "S22", c.now)  # issued in 2027
    original_bundle = ta.evidence_bundle(original_req, original, [mandate])
    issued = c.now
    c.now += 3 * 365 * DAY  # the holder loses it; a duplicate is issued three years later
    reissue = ta.record_id(original["receipt"])
    req, out = issue(c, registrar, mandate, "S22-duplicate", issued, reissue_of=reissue)
    assert decision(out)[0] == "committed", decision(out)
    bundle = ta.evidence_bundle(req, out, [mandate], original=original_bundle)
    assert ta.verify_evidence(bundle, c.directory).status == ta.VALID
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [mandate]), c.directory).status == ta.UNKNOWN
    # A "re-issue" that points at nothing, or claims another date, is refused.
    assert refused(issue(c, registrar, mandate, "S23", issued, reissue_of="0" * 64)[1], "committed original")
    assert refused(issue(c, registrar, mandate, "S24", issued - 30 * DAY, reissue_of=reissue)[1],
                   "differs from its original")


def test_e4_verifier_rejects_a_site_signed_back_dated_certificate():
    c, registrar, mandate = registry()
    old = c.now - 4 * 365 * DAY
    document = certificate("S21", old)
    req = ta.make_request(registrar, [ta.record_id(mandate)], "issue_certificate", DEGREES + "S21", c.now,
                          content=document, claimed_at=old)
    out = c.gw._record(req, req["body"], "committed", "", None, ta.content_hash(document), c.now,
                       extra={"claimed_at": old, "backdate_tolerance_ms": TOLERANCE,
                              "output_hash": ta.content_hash(document)})
    verdict = ta.verify_evidence(ta.evidence_bundle(req, out, [mandate]), c.directory)
    assert verdict.status == ta.INVALID and "back-dated" in verdict.reasons[0]


# --- E5: the proctor that flagged too many -----------------------------------

CANDIDATES = "https://exam.example/entrance-2027/candidates/"


def test_e5_early_warning_then_stop_all_stops_every_proctoring_agent():
    c = Campus(warn_ratio=0.5)
    other_site, other_id = identity(c.directory, "site")
    second = ta.SiteGateway(other_site, other_id, c.directory, lambda: c.now)
    for gw in (c.gw, second):
        for n in range(1, 21):
            gw.subject_of[f"{CANDIDATES}c{n:02d}/flag"] = ta.shake256(f"exam-salt|candidate-{n}")
    flags = {"id": "session-1-auto-flags", "purpose": "detect prohibited behaviour during tests",
             "max_subjects": 6}  # 60 auto-flags scaled down
    agents = [ta.Signer.generate() for _ in range(2)]
    mandates = [c.mandate(a, ["create"], [CANDIDATES], exposure=dict(flags)) for a in agents]

    def flag(i, n, gw=None):
        req = ta.make_request(agents[i], [ta.record_id(mandates[i])], "create", f"{CANDIDATES}c{n:02d}/flag",
                              c.now, content=b"synthetic flag", purpose=flags["purpose"])
        return req, (gw or c.gw).submit(req, [mandates[i]], content=b"synthetic flag")

    for n in (1, 2):
        assert "warning" not in flag(0, n)[1]["receipt"]["body"]
    req, out = flag(1, 3)  # three of six candidates flagged: the 50% early warning
    assert out["receipt"]["body"]["warning"] == {"kind": "exposure", "used": 3, "limit": 6, "ratio": 50}
    assert c.gw.alerts[0]["kind"] == "exposure" and c.verify(req, out, mandates[1]) == ta.VALID
    # The chief proctor's institution stops every proctoring agent at every site.
    c.now += MINUTE
    assert c.directory.publish_stop(ta.issue_stop_all(c.institution, c.institution_id, c.now), c.now)
    for i in (0, 1):
        for gw in (c.gw, second):
            req, out = flag(i, 10 + i, gw)
            assert refused(out, "Stop All")
            assert ta.verify_evidence(ta.evidence_bundle(req, out, [mandates[i]]), c.directory).status == ta.VALID
    assert f"{CANDIDATES}c10/flag" not in c.gw.store  # nobody suspended after the stop


# --- E6: results day, one campus offline -------------------------------------

ADVISING = "https://university.example/advising/students/"


def test_e6_offline_campus_cannot_exceed_its_lease():
    c = Campus()
    ledger_key, ledger_id = identity(c.directory)
    ledger = SharedLimitLedger(ledger_key, ledger_id, lambda: c.now)
    campus_b_key, campus_b_id = identity(c.directory, "site")
    link_b = LedgerLink(ledger, campus_b_id)
    campus_b = ta.SiteGateway(campus_b_key, campus_b_id, c.directory, lambda: c.now, shared_ledger=link_b)
    for n in range(1, 41):
        resource = f"{ADVISING}{n:03d}"
        campus_b.store[resource] = b"synthetic advising record"
        campus_b.subject_of[resource] = ta.shake256(f"university-salt|student-{n}")
    daily = {"id": "results-day-advising", "purpose": "academic advising on results day", "max_subjects": 30}
    limit = ta.shared_limit_id(c.institution_id, "exposure", daily["id"])
    ledger.ensure_limit(limit, 30, "data-subjects:" + daily["purpose"])  # 3,000 a day, scaled
    advisor = ta.Signer.generate()
    mandate = c.mandate(advisor, ["read"], [ADVISING], exposure=dict(daily))
    campus_b.take_lease(c.institution_id, "exposure", daily["id"], 6, c.now + 6 * HOUR)  # campus B's 600

    def advise(n):
        req = ta.make_request(advisor, [ta.record_id(mandate)], "read", f"{ADVISING}{n:03d}", c.now,
                              purpose=daily["purpose"])
        return campus_b.submit(req, [mandate])

    link_b.online = False  # the WAN link to campus B fails
    assert all(decision(advise(n))[0] == "committed" for n in range(1, 7))  # its full lease
    assert decision(advise(3))[0] == "committed"  # the same student again costs nothing
    assert refused(advise(7), "would exceed this site's lease")
    with pytest.raises(ta.LedgerUnavailable):  # no new lease during the partition
        link_b.take_lease(limit, campus_b_id, 2, c.now + HOUR)
    link_b.online = True
    c.now += 6 * HOUR  # lease expired; reconnecting settles it
    assert decision(advise(7))[0] == "committed"
    state = ledger.state(limit)
    assert (state["consumed"], state["leased"]) == (7, 0) and state["available"] == 23


def test_e3_a_back_dated_deadline_cannot_invalidate_earlier_changes():
    c, agent, mandate, *_ = results_day()
    c.now = T0 + HOUR  # before results publication
    req, out = change_grade(c, agent, mandate, 1)
    assert decision(out)[0] == "committed"
    # Later, a deadline dated before that change is published.
    early = ta.issue_deadline(c.site, c.site_id, ta.make_scope(["grade_change"], [RESULTS]), T0 - HOUR)
    assert c.directory.publish_deadline(early, T0 + 5 * HOUR)
    assert c.verify(req, out, mandate) == ta.VALID  # effective from publication, not its stated date
