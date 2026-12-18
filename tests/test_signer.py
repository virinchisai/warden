"""Signature verification tests. Run against every registered algorithm, so a new
signer (e.g. post-quantum) gets the same coverage without new tests."""

import pytest

from warden import signer

ALGS = signer.algorithms()


def test_at_least_one_algorithm_and_default_is_registered():
    assert ALGS
    assert signer.DEFAULT_ALG in ALGS


@pytest.mark.parametrize("alg", ALGS)
def test_sign_verify_roundtrip(alg):
    s = signer.get_signer(alg)
    priv, pub = s.generate()
    sig = s.sign(priv, b"hello")
    assert s.verify(pub, b"hello", sig)


@pytest.mark.parametrize("alg", ALGS)
def test_tampered_data_fails(alg):
    s = signer.get_signer(alg)
    priv, pub = s.generate()
    sig = s.sign(priv, b"hello")
    assert not s.verify(pub, b"hellp", sig)


@pytest.mark.parametrize("alg", ALGS)
def test_wrong_key_fails(alg):
    s = signer.get_signer(alg)
    priv, _ = s.generate()
    _, other_pub = s.generate()
    assert not s.verify(other_pub, b"hello", s.sign(priv, b"hello"))


@pytest.mark.parametrize("alg", ALGS)
def test_malformed_signature_and_key_fail_without_raising(alg):
    s = signer.get_signer(alg)
    _, pub = s.generate()
    assert not s.verify(pub, b"hello", b"short")
    assert not s.verify(b"bad-key", b"hello", b"x" * 64)


def test_unknown_algorithm_raises():
    with pytest.raises(signer.UnknownAlgorithm):
        signer.get_signer("no-such-alg")


@pytest.mark.parametrize("alg", ALGS)
def test_signed_payload_roundtrip_and_tamper(alg):
    priv, pub = signer.get_signer(alg).generate()
    signed = signer.sign_payload({"a": 1, "b": "x"}, alg, "kid1", priv)
    assert signed["alg"] == alg and signed["kid"] == "kid1" and signed["sig"]
    assert signer.verify_payload(signed, pub)

    assert not signer.verify_payload({**signed, "a": 2}, pub)
    assert not signer.verify_payload({**signed, "extra": True}, pub)
    # alg and kid are covered by the signature: they cannot be swapped
    assert not signer.verify_payload({**signed, "kid": "kid2"}, pub)
    assert not signer.verify_payload({**signed, "sig": "!!not-base64!!"}, pub)
    assert not signer.verify_payload({k: v for k, v in signed.items() if k != "sig"}, pub)


def test_verify_payload_unknown_alg_raises():
    with pytest.raises(signer.UnknownAlgorithm):
        signer.verify_payload({"alg": "no-such-alg", "kid": "k", "sig": "AA=="}, b"")


def test_canonical_is_key_order_independent():
    assert signer.canonical({"b": 1, "a": [1, 2]}) == signer.canonical({"a": [1, 2], "b": 1})
    assert signer.canonical({"a": 1}) == b'{"a":1}'


def test_digest_is_tagged_and_deterministic():
    d = signer.digest(b"x")
    assert d == signer.digest(b"x") != signer.digest(b"y")
    alg, _, hexval = d.partition(":")
    assert alg == signer.DEFAULT_DIGEST and hexval


def test_digest_unknown_alg_raises():
    with pytest.raises(signer.UnknownAlgorithm):
        signer.digest(b"x", "no-such-digest")


def test_key_id_is_stable_and_key_specific():
    s = signer.get_signer(signer.DEFAULT_ALG)
    _, pub1 = s.generate()
    _, pub2 = s.generate()
    kid = signer.key_id(signer.DEFAULT_ALG, pub1)
    assert kid == signer.key_id(signer.DEFAULT_ALG, pub1) != signer.key_id(signer.DEFAULT_ALG, pub2)


HYBRID = "ed25519+ml-dsa-65"


@pytest.mark.parametrize("alg", [a for a in ALGS if "+" in a])
def test_hybrid_needs_both_parts(alg):
    s = signer.get_signer(alg)
    priv, pub = s.generate()
    sig = s.sign(priv, b"hello")
    assert s.verify(pub, b"hello", sig)
    ed_len = 64
    bad_ed = bytes([sig[0] ^ 1]) + sig[1:]
    bad_pq = sig[:ed_len] + bytes([sig[ed_len] ^ 1]) + sig[ed_len + 1:]
    assert not s.verify(pub, b"hello", bad_ed)
    assert not s.verify(pub, b"hello", bad_pq)
    # The Ed25519 half alone is not a valid Ed25519 signature on the message (domain separated).
    ed = signer.get_signer(signer.DEFAULT_ALG)
    assert not ed.verify(pub[:32], b"hello", sig[:ed_len])


@pytest.mark.skipif(HYBRID not in ALGS, reason="install the pq extra")
def test_hybrid_slip_and_rotation_from_classical():
    from warden.slips import Scope, issue_slip, new_key, verify_slip

    old_key, old_priv = new_key("alice@example.com", signer.DEFAULT_ALG, 1)
    new_key_, new_priv = new_key("alice@example.com", HYBRID, 2)
    scope = Scope(("acme/api",), ("pulls:create",))
    old = issue_slip("a", old_key, old_priv, scope, 600, 100)
    new = issue_slip("a", new_key_, new_priv, scope, 600, 100)
    ring = {old_key.kid: old_key, new_key_.kid: new_key_}
    assert old.alg == signer.DEFAULT_ALG and new.alg == HYBRID
    assert verify_slip(old, ring, 200).allowed and verify_slip(new, ring, 200).allowed
