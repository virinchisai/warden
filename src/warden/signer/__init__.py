"""Signing, hashing and canonical encoding.

This is the only package allowed to name a crypto algorithm. Everything else
passes algorithm IDs around as opaque strings (from config or from the signed
object itself). To add a scheme (e.g. post-quantum), add a Signer class and
register it in _SIGNERS.
"""

import base64
import binascii
import hashlib
import json
from typing import Protocol

from . import ssh
from .ed25519 import Ed25519Signer


class Signer(Protocol):
    alg_id: str

    def generate(self) -> tuple[bytes, bytes]:
        """Return (private_key, public_key) as raw bytes."""

    def sign(self, private_key: bytes, data: bytes) -> bytes: ...

    def verify(self, public_key: bytes, data: bytes, sig: bytes) -> bool:
        """Return False on any bad signature or malformed key; never raise."""


class UnknownAlgorithm(ValueError):
    pass


_SIGNERS: dict[str, Signer] = {s.alg_id: s for s in (Ed25519Signer(),)}

try:  # hybrid post-quantum signer, available with the optional `pq` extra
    from .hybrid import HYBRID_SIGNERS

    _SIGNERS.update({s.alg_id: s for s in HYBRID_SIGNERS})
except ImportError:
    pass

_DIGESTS = {"sha256": hashlib.sha256}

DEFAULT_ALG = "ed25519"
DEFAULT_DIGEST = "sha256"


def algorithms() -> list[str]:
    return sorted(_SIGNERS)


def get_signer(alg: str) -> Signer:
    try:
        return _SIGNERS[alg]
    except KeyError:
        raise UnknownAlgorithm(f"unknown signing algorithm: {alg!r}") from None


def digest(data: bytes, alg: str = DEFAULT_DIGEST) -> str:
    """Return '<alg>:<hex>', so stored hashes say which algorithm made them."""
    try:
        fn = _DIGESTS[alg]
    except KeyError:
        raise UnknownAlgorithm(f"unknown digest algorithm: {alg!r}") from None
    return f"{alg}:{fn(data).hexdigest()}"


def canonical(obj) -> bytes:
    """Deterministic JSON bytes: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def key_id(alg: str, public_key: bytes) -> str:
    return digest(alg.encode() + b":" + public_key).partition(":")[2][:16]


def sign_payload(payload: dict, alg: str, kid: str, private_key: bytes) -> dict:
    """Return payload plus alg, kid and sig. The signature covers alg and kid."""
    body = {**payload, "alg": alg, "kid": kid}
    return {**body, "sig": b64e(get_signer(alg).sign(private_key, canonical(body)))}


def verify_payload(signed: dict, public_key: bytes) -> bool:
    """Verify a dict made by sign_payload. Raises UnknownAlgorithm for an unregistered alg."""
    alg = signed.get("alg")
    s = get_signer(alg) if alg != ssh.ALG else ssh
    body = {k: v for k, v in signed.items() if k != "sig"}
    try:
        sig = b64d(signed["sig"])
    except (KeyError, TypeError, ValueError, binascii.Error):
        return False
    return s.verify(public_key, canonical(body), sig)
