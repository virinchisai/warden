"""GitHub App identity: JWT, installation-token exchange, caching and refresh, proxy use."""

import base64
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from warden.proxy.github_app import GitHubAppToken
from warden.signer.github_app import github_app_jwt

NOW = 1_800_000_000


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def verify_jwt(token, public_key):
    header, claims, sig = token.split(".")
    public_key.verify(b64d(sig), f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return json.loads(b64d(header)), json.loads(b64d(claims))


def test_jwt_claims_and_signature(rsa_key):
    header, claims = verify_jwt(github_app_jwt(pem(rsa_key), "12345", NOW), rsa_key.public_key())
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert claims == {"iat": NOW - 60, "exp": NOW + 540, "iss": "12345"}


def test_jwt_rejects_non_rsa_key():
    with pytest.raises(ValueError):
        github_app_jwt(pem(ec.generate_private_key(ec.SECP256R1())), "1", NOW)


class FakeAppAPI(BaseHTTPRequestHandler):
    public_key = None
    mints: list = []
    status = 201

    def log_message(self, *a):
        pass

    def do_POST(self):
        assert self.path == "/app/installations/7/access_tokens"
        _, claims = verify_jwt(self.headers["Authorization"].removeprefix("Bearer "), self.public_key)
        FakeAppAPI.mints.append(claims)
        n = len(FakeAppAPI.mints)
        expires = datetime.fromtimestamp(claims["iat"] + 60 + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        body = json.dumps({"token": f"ghs_{n}", "expires_at": expires} if self.status == 201 else {"message": "nope"}).encode()
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def app_api(rsa_key, tmp_path):
    FakeAppAPI.public_key, FakeAppAPI.mints, FakeAppAPI.status = rsa_key.public_key(), [], 201
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAppAPI)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key_path = tmp_path / "app.pem"
    key_path.write_bytes(pem(rsa_key))
    yield f"http://127.0.0.1:{server.server_port}", key_path
    server.shutdown()


def test_installation_token_cached_then_refreshed(app_api):
    url, key_path = app_api
    now = [NOW]
    provider = GitHubAppToken(url, "42", "7", key_path, clock=lambda: now[0])
    assert provider() == "ghs_1" and provider() == "ghs_1"
    assert len(FakeAppAPI.mints) == 1 and FakeAppAPI.mints[0]["iss"] == "42"
    now[0] += 3600 - 300  # inside the 5-minute refresh margin
    assert provider() == "ghs_2"


def test_failed_exchange_raises(app_api):
    url, key_path = app_api
    FakeAppAPI.status = 404
    with pytest.raises(ValueError, match="HTTP 404"):
        GitHubAppToken(url, "42", "7", key_path, clock=lambda: NOW)()


def test_missing_key_file_raises(tmp_path):
    with pytest.raises(ValueError, match="not found"):
        GitHubAppToken("https://api.github.com", "1", "2", tmp_path / "missing.pem")


def test_proxy_returns_502_when_token_provider_fails(tmp_path):
    """A broken app identity must not fall back to forwarding without auth."""
    import time

    from test_proxy_server import FakeGitHub, call, register, serve

    from warden import signer
    from warden.proxy import Enforcer, make_server
    from warden.slips import Scope, issue_slip, new_key, store

    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, 0)
    store.save_key(tmp_path / "keys", key, priv)
    slip = issue_slip("claude-code", key, priv, Scope(("acme/api",), ("pulls:read",)), 600, int(time.time()))
    FakeGitHub.calls = []
    upstream = serve(ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub))

    def broken():
        raise ValueError("GitHub App token exchange failed: HTTP 401")

    token, api = register(tmp_path, slip)
    proxy = serve(make_server("127.0.0.1", 0, Enforcer(tmp_path / "keys", tmp_path / "r.jsonl", lambda r, n: None),
                              f"http://127.0.0.1:{upstream.server_port}", broken, lambda o: None, api))
    try:
        status, _, body = call(proxy.server_port, "GET", "/repos/acme/api/pulls", token)
        assert status == 502 and "token exchange failed" in body["warden"]["reason"]
        assert FakeGitHub.calls == []
    finally:
        proxy.shutdown()
        upstream.shutdown()
