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
    for preset in ("read", "fix"):
        cfg.policy.check_scope(build_scope(["acme/api"], preset), "alice@example.com")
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
