"""Slip issue and verification tests."""

import dataclasses

import pytest

from warden import signer
from warden.slips import MAX_TTL_SECONDS, Rule, Scope, Slip, issue_slip, new_key, verify_slip

NOW = 1_800_000_000
ALG = signer.DEFAULT_ALG
SCOPE = Scope(
    repos=("acme/api",),
    allow=("contents:read", "pulls:create"),
    deny=(Rule("pulls:merge", {"base": "main"}),),
)


@pytest.fixture
def alice():
    return new_key("alice@example.com", ALG, NOW)


@pytest.fixture
def slip(alice):
    key, priv = alice
    return issue_slip("claude-code", key, priv, SCOPE, ttl_seconds=3600, now=NOW)


def keyring(*keys):
    return {k.kid: k for k in keys}


def test_issue_sets_issuer_alg_kid(slip, alice):
    key, _ = alice
    assert slip.issuer == "alice@example.com"
    assert slip.alg == key.alg and slip.kid == key.kid
    assert slip.expires_at == NOW + 3600


def test_valid_slip_verifies(slip, alice):
    d = verify_slip(slip, keyring(alice[0]), NOW + 10)
    assert d.allowed, d.reason
    assert slip.slip_id in d.rule


def test_expired_slip_rejected(slip, alice):
    d = verify_slip(slip, keyring(alice[0]), slip.expires_at)
    assert not d.allowed and "expired" in d.reason


def test_not_yet_valid_slip_rejected(slip, alice):
    d = verify_slip(slip, keyring(alice[0]), NOW - 3600)
    assert not d.allowed and "not yet valid" in d.reason


def test_tampered_scope_rejected(slip, alice):
    wider = dataclasses.replace(slip, scope=Scope(repos=("acme/*",), allow=SCOPE.allow, deny=SCOPE.deny))
    d = verify_slip(wider, keyring(alice[0]), NOW)
    assert not d.allowed and "signature" in d.reason


def test_tampered_expiry_rejected(slip, alice):
    longer = dataclasses.replace(slip, expires_at=slip.expires_at + 86400)
    assert not verify_slip(longer, keyring(alice[0]), NOW).allowed


def test_unknown_kid_rejected(slip):
    d = verify_slip(slip, {}, NOW)
    assert not d.allowed and "unknown key" in d.reason


def test_issuer_must_own_signing_key(alice):
    # Bob signs a slip that claims Alice approved it.
    bob_key, bob_priv = new_key("bob@example.com", ALG, NOW)
    forged = issue_slip("claude-code", bob_key, bob_priv, SCOPE, 3600, NOW)
    forged = dataclasses.replace(forged, issuer="alice@example.com")
    forged = dataclasses.replace(forged, sig=signer.sign_payload(forged.payload(), ALG, bob_key.kid, bob_priv)["sig"])
    d = verify_slip(forged, keyring(alice[0], bob_key), NOW)
    assert not d.allowed and "not owned by issuer" in d.reason


def test_key_alg_mismatch_rejected(slip, alice):
    key = dataclasses.replace(alice[0], alg="other-alg")
    d = verify_slip(slip, keyring(key), NOW)
    assert not d.allowed and "algorithm" in d.reason


def test_unknown_slip_alg_rejected_not_raised(slip, alice):
    odd = dataclasses.replace(slip, alg="no-such-alg")
    key = dataclasses.replace(alice[0], alg="no-such-alg")
    d = verify_slip(odd, keyring(key), NOW)
    assert not d.allowed and "algorithm" in d.reason


def test_dict_roundtrip_still_verifies(slip, alice):
    again = Slip.from_dict(slip.to_dict())
    assert again == slip
    assert verify_slip(again, keyring(alice[0]), NOW).allowed


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("agent_id"),
        lambda d: d.update(expires_at="soon"),
        lambda d: d.update(expires_at=True),
        lambda d: d.update(scope={"repos": "acme/api", "allow": [], "deny": []}),
        lambda d: d.update(scope={"repos": [], "allow": [1], "deny": []}),
        lambda d: d.update(scope={"repos": [], "allow": [], "deny": [{"action": "x", "when": {"base": 1}}]}),
        lambda d: d.update(sig=None),
    ],
)
def test_from_dict_rejects_malformed_input(slip, mutate):
    d = slip.to_dict()
    mutate(d)
    with pytest.raises(ValueError):
        Slip.from_dict(d)


def test_revoked_slip_rejected(slip, alice):
    d = verify_slip(slip, keyring(alice[0]), NOW, revoked={slip.slip_id})
    assert not d.allowed and "revoked" in d.reason
    assert verify_slip(slip, keyring(alice[0]), NOW, revoked={"other"}).allowed


def test_token_roundtrip(slip):
    assert Slip.from_token(slip.to_token()) == slip


@pytest.mark.parametrize("token", ["", "!!!", "e30", "bnVsbA"])  # "e30" = {}, "bnVsbA" = null
def test_bad_token_raises_value_error(token):
    with pytest.raises(ValueError):
        Slip.from_token(token)


def test_ttl_must_be_short_and_positive(alice):
    key, priv = alice
    for ttl in (0, -1, MAX_TTL_SECONDS + 1):
        with pytest.raises(ValueError):
            issue_slip("claude-code", key, priv, SCOPE, ttl, NOW)


def test_new_key_kid_and_owner(alice):
    key, priv = alice
    assert key.owner == "alice@example.com" and key.alg == ALG and key.kid and priv
