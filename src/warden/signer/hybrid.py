"""Hybrid Ed25519 + ML-DSA (FIPS 204) signers: ed25519+ml-dsa-65 and ed25519+ml-dsa-87.

A signature is valid only if BOTH parts verify, so it stays secure while either
scheme holds: Ed25519 against today's attacks, ML-DSA against a future quantum
computer. Needs the optional `pq` extra (pqcrypto, Rust bindings to PQClean).

Layout (fixed offsets, lengths checked exactly):
  public key  = Ed25519 public (32)  || ML-DSA public
  private key = Ed25519 private (32) || ML-DSA private
  signature   = Ed25519 sig (64)     || ML-DSA sig
Both parts sign the same message, prefixed with the algorithm ID (domain separation).
ML-DSA-87 is the size the US government's 2 Dec 2026 PQC guidance names for signatures.
"""

from pqcrypto.sign import ml_dsa_65, ml_dsa_87

from .ed25519 import Ed25519Signer

_ED_PUB, _ED_PRIV, _ED_SIG = 32, 32, 64


class HybridEd25519MLDSASigner:
    def __init__(self, alg_id: str, pq_module):
        self.alg_id, self._pq, self._ed = alg_id, pq_module, Ed25519Signer()
        self._domain = f"warden-hybrid-v1:{alg_id}:".encode()

    def generate(self) -> tuple[bytes, bytes]:
        ed_priv, ed_pub = self._ed.generate()
        pq_pub, pq_priv = self._pq.keygen()
        return ed_priv + pq_priv, ed_pub + pq_pub

    def sign(self, private_key: bytes, data: bytes) -> bytes:
        if len(private_key) != _ED_PRIV + self._pq.SECRET_KEY_SIZE:
            raise ValueError(f"wrong private key length for {self.alg_id}")
        msg = self._domain + data
        return self._ed.sign(private_key[:_ED_PRIV], msg) + self._pq.sign(private_key[_ED_PRIV:], msg)

    def verify(self, public_key: bytes, data: bytes, sig: bytes) -> bool:
        if len(public_key) != _ED_PUB + self._pq.PUBLIC_KEY_SIZE or len(sig) != _ED_SIG + self._pq.SIGNATURE_SIZE:
            return False
        msg = self._domain + data
        if not self._ed.verify(public_key[:_ED_PUB], msg, sig[:_ED_SIG]):
            return False
        try:
            self._pq.verify(public_key[_ED_PUB:], msg, sig[_ED_SIG:])
        except Exception:  # pqcrypto raises InvalidSignatureError, other errors on malformed input
            return False
        return True


HYBRID_SIGNERS = (HybridEd25519MLDSASigner("ed25519+ml-dsa-65", ml_dsa_65),
                  HybridEd25519MLDSASigner("ed25519+ml-dsa-87", ml_dsa_87))
