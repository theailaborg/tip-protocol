"""WebAuthn checks on a TIP Approval assertion: relying party, origin and
sign count (review of #413, fix 3)."""
import hashlib

import tip_approval as tap

CH = hashlib.sha256(b"challenge").digest()


def test_a_good_assertion_verifies():
    d = tap.Authenticator()
    assert tap.verify_assertion(d.assert_(CH), CH, d.public_key_pem) is None


def test_an_assertion_for_another_relying_party_is_refused():
    d = tap.Authenticator(rp_id="evil.example")
    why = tap.verify_assertion(d.assert_(CH), CH, d.public_key_pem)
    assert why == "the WebAuthn assertion was made for another relying party"


def test_an_assertion_from_another_origin_is_refused():
    d = tap.Authenticator()
    why = tap.verify_assertion(d.assert_(CH, origin="https://evil.example"), CH, d.public_key_pem)
    assert why == "the WebAuthn assertion was made at another origin"


def test_a_site_can_name_its_own_relying_party_and_origins():
    d = tap.Authenticator(rp_id="bank.example")
    a = d.assert_(CH, origin="https://bank.example")
    assert tap.verify_assertion(a, CH, d.public_key_pem) is not None
    assert tap.verify_assertion(a, CH, d.public_key_pem, "bank.example", ("https://bank.example",)) is None


def test_a_sign_count_that_does_not_move_forward_is_refused():
    d = tap.Authenticator()
    first = d.assert_(CH)
    second = d.assert_(CH)
    assert tap.verify_assertion(second, CH, d.public_key_pem, prior_sign_count=tap.sign_count(first)) is None
    why = tap.verify_assertion(first, CH, d.public_key_pem, prior_sign_count=tap.sign_count(second))
    assert "sign count" in why
    assert "sign count" in tap.verify_assertion(second, CH, d.public_key_pem,
                                                prior_sign_count=tap.sign_count(second))


def test_authenticators_that_always_report_zero_are_accepted():
    d = tap.Authenticator()
    d.sign_count = -1                                  # assert_ adds one: reports 0
    a = d.assert_(CH)
    assert tap.sign_count(a) == 0
    assert tap.verify_assertion(a, CH, d.public_key_pem, prior_sign_count=0) is None


def test_the_site_remembers_sign_counts_so_a_cloned_credential_is_refused():
    import tip_agentic as ta
    site, agent, owner = ta.Signer.generate(), ta.Signer.generate(), ta.Signer.generate()
    owner_id = ta.tip_id("IN", owner.public_key_hex)
    now = [1_800_000_000_000]
    d = tap.Authenticator()
    import interim_devices as idev
    devices = idev.MemoryLedger()
    chain = idev.enroll_first_device(devices, owner_id, d, now[0] - 2 * 86_400_000)
    desk = tap.ApprovalDesk(site, lambda: now[0], devices, lambda a, c: (True, "", now[0]))
    root = {"body": {"issuer": owner_id}}

    def approve(state=None):
        req = ta.make_request(agent, [], "delete", "https://a.example/x", now[0])
        ch = desk.challenge(req)
        saved = d.sign_count
        if state is not None:
            d.sign_count = state                       # a clone that starts from an old count
        ap = tap.make_approval(owner_id, req, ch, d, now[0], now[0] + 60_000, device_chain=chain)
        if state is not None:
            d.sign_count = saved
        return req, ap

    req, ap = approve()
    assert desk.check(ap, req, root, "ctid")[0] is None
    desk.consume(ap)
    req, cloned = approve(state=0)                     # reports count 1 again
    assert "sign count" in desk.check(cloned, req, root, "ctid")[0]
    req, ap = approve()
    assert desk.check(ap, req, root, "ctid")[0] is None
