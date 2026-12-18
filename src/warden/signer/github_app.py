"""JWT for authenticating as a GitHub App. GitHub fixes the algorithm (RS256),
so it lives here with the other algorithm-specific code."""

import base64
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def github_app_jwt(private_key_pem: bytes, app_id: str, now: int) -> str:
    """Short-lived JWT (9 min, backdated 60 s for clock drift) to exchange for an installation token."""
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("GitHub App private key must be an RSA key (.pem from the app settings page)")
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}, separators=(",", ":")).encode())
    signing_input = f"{header}.{claims}".encode()
    return f"{header}.{claims}.{_b64url(key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()))}"
