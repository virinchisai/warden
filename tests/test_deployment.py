import configparser
import http.client
import json
from pathlib import Path

from test_mcp import stack  # noqa: F401
from warden import config
from warden.slips import build_scope

ROOT = Path(__file__).resolve().parents[1]


def test_service_matches_reference_config():
    unit = configparser.ConfigParser()
    unit.read(ROOT / "deploy/warden.service")
    service = unit["Service"]
    cfg = config.load(str(ROOT / "deploy/warden.toml"))
    assert service["User"] == "warden"
    assert service["ProtectSystem"] == "strict"
    assert cfg.data_dir == Path("/var/lib") / service["StateDirectory"]
    assert service["ExecStart"].endswith("--config /etc/warden/warden.toml proxy")
    assert cfg.tls_cert and cfg.tls_key and cfg.github_app_key
    assert cfg.production and cfg.approval_mode == "security-key" and cfg.proxy_host == "127.0.0.1"
    cfg.policy.check_scope(build_scope(["acme/api"], "read"), "alice@example.com")
    assert not cfg.policy.permits("acme/api", "alice@example.com", "contents:write")
    assert not cfg.policy.permits("acme/api", "alice@example.com", "pulls:merge")


def test_health_is_authenticated_and_local(stack):  # noqa: F811
    client, gh, _, cfg, port = stack

    def probe(token):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            connection.request("GET", "/_warden/health", headers={"Authorization": "Bearer " + token})
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    assert probe("wag_invalid")[0] == 401
    assert probe(client._token) == (200, {"status": "ready"})
    cfg.revocations.write_text("incomplete\n")
    assert probe(client._token) == (503, {"status": "unavailable"})
    assert not gh.calls


def test_production_writes_require_an_exact_reviewed_repository(tmp_path):
    import pytest

    text = (ROOT / "deploy/warden.toml").read_text()
    path = tmp_path / "warden.toml"
    path.write_text(text.replace("ci_reviewed_repositories = []", 'ci_reviewed_repositories = ["acme/api"]'))
    cfg = config.load(str(path))
    cfg.policy.check_scope(build_scope(["acme/api"], "fix"), "alice@example.com")
    assert not cfg.policy.permits("acme/other", "alice@example.com", "contents:write")
    for before, after in [
        ("security-key", "local"), ("production = true", 'production = "true"'),
        ("ci_reviewed_repositories = []", 'ci_reviewed_repositories = ["acme/*"]'),
        ('"pulls:create"', '"pulls:merge"'), ("https://api.github.com", "http://127.0.0.1"),
    ]:
        path.write_text(text.replace(before, after))
        with pytest.raises(ValueError):
            config.load(str(path))


def test_production_custom_grants_never_bypass_fix_rules(tmp_path):
    from warden import signer
    from warden.proxy import Enforcer
    from warden.slips import Scope, issue_slip, new_key, store

    path = tmp_path / "config.toml"
    path.write_text((ROOT / "deploy/warden.toml").read_text().replace(
        "ci_reviewed_repositories = []", 'ci_reviewed_repositories = ["acme/api"]'))
    policy = config.load(str(path)).policy
    key, private = new_key("alice@example.com", signer.DEFAULT_ALG, 10)
    store.save_key(tmp_path, key, private)
    slip = issue_slip("bot", key, private, Scope(("acme/api",), ("contents:write",)), 60, 10)
    proxy = Enforcer(tmp_path, tmp_path / "rev.jsonl", lambda *_: None, policy=policy, clock=lambda: 20)
    result = proxy.decide("PUT", "/repos/acme/api/contents/test.py", slip.to_token(), "bot", b'{"branch":"main"}')
    assert not result.decision.allowed and result.decision.tripwire


def test_bounded_worker_pool_recovers_after_overload(tmp_path, monkeypatch):
    import socket

    from warden.proxy import Enforcer, server
    from warden.proxy.agent_api import AgentAPI

    monkeypatch.setattr(server, "MAX_WORKERS", 2)
    proxy = Enforcer(tmp_path, tmp_path / "revocations.jsonl", lambda *_: None)
    api = AgentAPI(tmp_path, tmp_path, tmp_path / "receipts", "proxy")
    with server.make_server("127.0.0.1", 0, proxy, "https://api.github.com", None, agent_api=api) as srv:
        assert srv.slots.acquire(False) and srv.slots.acquire(False)
        left, right = socket.socketpair()
        with left, right:
            right.settimeout(2)
            srv.process_request(left, ("127.0.0.1", 1))
            assert right.recv(1) == b""
        srv.slots.release()
        srv.slots.release()
        left, right = socket.socketpair()
        with left, right:
            right.settimeout(2)
            right.sendall(b"GET / HTTP/1.0\r\n\r\n")
            srv.process_request(left, ("127.0.0.1", 1))
            assert b"401" in right.recv(128)
