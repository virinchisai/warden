"""Create keys, issue slips, verify slips. Algorithms are chosen by the caller (config)."""

import binascii
import dataclasses
import uuid

from warden import signer

from .models import Decision, Key, Scope, Slip

MAX_TTL_SECONDS = 24 * 3600  # slips are short-lived by design
CLOCK_SKEW_SECONDS = 60


def new_key(owner: str, alg: str, now: int) -> tuple[Key, bytes]:
    """Return (public Key record, raw private key)."""
    priv, pub = signer.get_signer(alg).generate()
    return Key(signer.key_id(alg, pub), alg, signer.b64e(pub), owner, now), priv


def issue_slip(
    agent_id: str, key: Key, private_key: bytes, scope: Scope, ttl_seconds: int, now: int, slip_id: str | None = None
) -> Slip:
    """Sign a slip as key.owner, the approving human."""
    if not 0 < ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"ttl must be between 1 and {MAX_TTL_SECONDS} seconds")
    slip = Slip(slip_id or uuid.uuid4().hex, agent_id, key.owner, scope, now, now + ttl_seconds)
    signed = signer.sign_payload(slip.payload(), key.alg, key.kid, private_key)
    return dataclasses.replace(slip, alg=signed["alg"], kid=signed["kid"], sig=signed["sig"])


def verify_slip(slip: Slip, keyring: dict[str, Key], now: int, revoked: set[str] | frozenset[str] = frozenset(),
                *, receipt_signer: str = "warden-proxy", approvers: frozenset[str] | None = None,
                approval_mode: str = "local") -> Decision:
    """Check revocation, signature, key ownership and validity window. Scope is checked separately."""
    rule = f"slip:{slip.slip_id}"

    def deny(reason: str) -> Decision:
        return Decision(False, rule, reason)

    if slip.issuer in ("warden-proxy", receipt_signer):
        return deny("receipt signer cannot approve slips")
    if approvers is not None and slip.issuer not in approvers:
        return deny("issuer is not a trusted slip approver")
    if slip.slip_id in revoked:
        return deny("slip has been revoked")
    cutoffs = getattr(revoked, "agents", {})
    if slip.issued_at <= cutoffs.get("*", -1):
        return deny("slip revoked during proxy recovery")
    cutoff = cutoffs.get(slip.agent_id)
    if cutoff is not None and slip.issued_at <= cutoff:
        return deny(f"agent {slip.agent_id!r} hit a tripwire; every slip it got until then is revoked")
    key = keyring.get(slip.kid)
    if key is None:
        return deny(f"unknown key {slip.kid!r}")
    if key.alg != slip.alg:
        return deny(f"key algorithm {key.alg!r} does not match slip algorithm {slip.alg!r}")
    if key.owner != slip.issuer:
        return deny(f"signing key {key.kid!r} is not owned by issuer {slip.issuer!r}")
    try:
        public = signer.b64d(key.public_key)
        if approval_mode != "local":
            if key.alg != signer.ssh.ALG:
                return deny("detached approval required")
            signer.ssh.public_key(public, hardware=approval_mode == "security-key")
        ok = signer.verify_payload(slip.to_dict(), public)
    except signer.UnknownAlgorithm:
        return deny(f"unsupported algorithm {slip.alg!r}")
    except (ValueError, binascii.Error):
        return deny(f"key {key.kid!r} has a malformed public key")
    if not ok:
        return deny("bad signature")
    if not 0 < slip.expires_at - slip.issued_at <= MAX_TTL_SECONDS:
        return deny(f"slip lifetime exceeds {MAX_TTL_SECONDS} seconds")
    if now < slip.issued_at - CLOCK_SKEW_SECONDS:
        return deny("slip is not yet valid")
    if now >= slip.expires_at:
        return deny("slip has expired")
    return Decision(True, rule, f"valid slip from {slip.issuer} for agent {slip.agent_id}")
