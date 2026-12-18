"""Ed25519 signer (classical). Keys and signatures are raw bytes."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class Ed25519Signer:
    alg_id = "ed25519"

    def generate(self) -> tuple[bytes, bytes]:
        sk = Ed25519PrivateKey.generate()
        return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()

    def sign(self, private_key: bytes, data: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(private_key).sign(data)

    def verify(self, public_key: bytes, data: bytes, sig: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(sig, data)
            return True
        except (InvalidSignature, ValueError):
            return False
