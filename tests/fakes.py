"""Test-only stand-ins for a second signing scheme and digest (e.g. post-quantum). Not secure."""

import hashlib
import hmac
import os


class FakeSigner:
    alg_id = "test-alg"

    def generate(self):
        k = os.urandom(32)
        return k, k

    def sign(self, private_key, data):
        return hmac.new(private_key, data, hashlib.sha256).digest()

    def verify(self, public_key, data, sig):
        return hmac.compare_digest(self.sign(public_key, data), sig)


FAKE_DIGEST = "test-digest"
fake_digest = hashlib.sha512
