"""Approval challenges are rate limited and capped per root issuer, so an
agent cannot flood a person with prompts (review of #413, fix 4; TIP for AI
Agents 1.12, Section 9.1)."""
import pytest

import tip_agentic as ta
import tip_approval as tap

T0 = 1_800_000_000_000


def setup():
    site, agent = ta.Signer.generate(), ta.Signer.generate()
    now = [T0]
    desk = tap.ApprovalDesk(site, lambda: now[0], {}, lambda a, c: (True, "", now[0]))
    req = lambda: ta.make_request(agent, [], "delete", f"https://a.example/{now[0]}", now[0])
    return desk, now, req


def test_at_most_five_challenges_in_ten_minutes_per_issuer():
    desk, now, req = setup()
    desk.max_open = 100                                       # only the rate counts here
    for i in range(tap.MAX_CHALLENGES_PER_WINDOW):
        desk.challenge(req(), "tip://id/IN-alice")
        now[0] += 60_000
    with pytest.raises(tap.ChallengeRefused, match="rate_limited"):
        desk.challenge(req(), "tip://id/IN-alice")
    desk.challenge(req(), "tip://id/IN-bob")                 # another issuer is not affected
    now[0] = T0 + tap.CHALLENGE_WINDOW_MS + 1                 # the window moves on
    desk.challenge(req(), "tip://id/IN-alice")


def test_open_challenges_are_capped_and_expired_ones_close():
    desk, now, req = setup()
    desk.max_per_window = 100
    for i in range(tap.MAX_OPEN_CHALLENGES):
        desk.challenge(req(), "tip://id/IN-alice")
    with pytest.raises(tap.ChallengeRefused, match="open"):
        desk.challenge(req(), "tip://id/IN-alice")
    assert len(desk._open) == tap.MAX_OPEN_CHALLENGES
    now[0] += tap.CHALLENGE_TTL_MS + 1
    desk.challenge(req(), "tip://id/IN-alice")
    assert len(desk._open) == 1                               # the expired ones were closed
