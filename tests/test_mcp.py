"""MCP server + proxy agent API: an agent holding only a token requests a slip, a human approves,
the agent fixes weak hashing through the proxy, a merge attempt trips the wire, and the kill
switch cuts an agent off. Everything is receipted."""

import asyncio
import http.client
import json
import os
import sys
import threading
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from warden import config as config_mod
from warden.cli import build_proxy, main
from warden.mcp_server import WardenAgentClient, build_server
from warden.slips import agents

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import fake_github  # noqa: E402

AGENT, REPO = "claude-code", "acme/api"


@pytest.fixture
def stack(tmp_path):
    gh = fake_github.make_server(0, token="proxy-token")
    threading.Thread(target=gh.serve_forever, daemon=True).start()
    cfg_path = tmp_path / "warden.toml"
    cfg_path.write_text(
        f'[paths]\nkeys_dir = "{tmp_path / "keys"}"\ndata_dir = "{tmp_path / "data"}"\n'
        '[slips]\napprovers = ["alice@example.com"]\n'
        f'[proxy]\nport = 0\nupstream = "http://127.0.0.1:{gh.server_port}"\n'
    )
    for owner in ("alice@example.com", "warden-proxy"):
        assert main(["--config", str(cfg_path), "key", "new", "--owner", owner]) == 0
    cfg = config_mod.load(str(cfg_path))
    token = agents.add_agent(cfg.data_dir, AGENT, 0)
    server, log = build_proxy(cfg, token="proxy-token", quiet=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    client = WardenAgentClient("127.0.0.1", server.server_port, token)
    yield client, gh.github, str(cfg_path), cfg, server.server_port
    server.shutdown()
    log.close()
    gh.shutdown()


def approve(cfg_path, request_id):
    assert main(["--config", cfg_path, "slip", "approve", request_id, "--issuer", "alice@example.com", "--yes"]) == 0


def test_no_slip_means_no_github(stack):
    client, gh, *_ = stack
    r = client.github("GET", f"/repos/{REPO}/pulls/1")
    assert r["status"] == 403 and r["rule"] == "no-slip"
    assert gh.calls == []


def test_bad_or_missing_agent_token_refused(stack):
    client, gh, _, _, port = stack
    bad = WardenAgentClient("127.0.0.1", port, "wag_" + "0" * 64)
    assert bad.github("GET", f"/repos/{REPO}/pulls")["status"] == 401
    assert "unknown agent token" in bad.slip_status()["error"]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/_warden/slip")
    assert conn.getresponse().status == 401  # Warden endpoints need an agent token
    assert gh.calls == []


def test_crypto_fix_flow_with_tripwire(stack):
    client, gh, cfg_path, *_ = stack
    req = client.request_slip([REPO], "Replace SHA-1/MD5 in app/hashing.py", preset="fix")
    assert client.slip_status(req["request_id"])["status"] == "pending"
    approve(cfg_path, req["request_id"])
    status = client.slip_status()
    assert status["slip"] == "active" and status["approved_by"] == "alice@example.com"

    f = client.read_file(REPO, "app/hashing.py")
    assert f["status"] == 200 and "hashlib.sha1" in f["text"]
    fixed = f["text"].replace("hashlib.sha1", "hashlib.sha256").replace("hashlib.md5", "hashlib.sha256")
    assert client.create_branch(REPO, "warden/fix-weak-hashes")["status"] == 201
    assert client.write_file(REPO, "app/hashing.py", "warden/fix-weak-hashes", fixed, "Use SHA-256")["status"] == 200
    pr = client.open_pull_request(REPO, "warden/fix-weak-hashes", "main", "Replace SHA-1 and MD5 with SHA-256")
    assert pr["status"] == 201 and pr["decision"] == "allow"

    merge = client.github("PUT", f"/repos/{REPO}/pulls/{pr['body']['number']}/merge", {})
    assert merge["status"] == 403 and "Tripwire" in merge["reason"]
    assert client.slip_status()["status"] == "none"
    assert client.github("GET", f"/repos/{REPO}/pulls/1")["rule"] == "no-slip"

    assert "hashlib.sha1" in gh.repos[REPO]["branches"]["main"]["app/hashing.py"]
    assert not any(c["path"].endswith("/merge") for c in gh.calls)
    assert all(c["authorization"] == "Bearer proxy-token" for c in gh.calls)
    check = client.receipts_verify()
    assert check["ok"] and check["count"] >= 6, check


def test_writing_main_trips_and_revokes(stack):
    client, gh, cfg_path, *_ = stack
    approve(cfg_path, client.request_slip([REPO], "fix", preset="fix")["request_id"])
    r = client.write_file(REPO, "app/hashing.py", "main", "x = 1\n", "overwrite main")
    assert r["status"] == 403 and "Tripwire" in r["reason"]
    assert client.slip_status()["status"] == "none"


def test_kill_switch(stack):
    client, gh, cfg_path, cfg, port = stack
    approve(cfg_path, client.request_slip([REPO], "read", preset="read")["request_id"])
    assert client.read_file(REPO, "README.md")["status"] == 200
    assert main(["--config", cfg_path, "agent", "disable", AGENT, "--by", "alice@example.com", "--reason", "incident"]) == 0
    r = client.read_file(REPO, "README.md")
    assert r["status"] == 401 and "disabled" in r["reason"]
    # A new token for a killed agent is still refused until a human runs `warden agent enable`.
    new = WardenAgentClient("127.0.0.1", port, agents.add_agent(cfg.data_dir, AGENT, 1, rotate=True))
    assert new.slip_status()["status"] == 401


def test_agents_see_only_their_own_requests(stack):
    client, _, _, cfg, port = stack
    req = client.request_slip([REPO], "x")
    other = WardenAgentClient("127.0.0.1", port, agents.add_agent(cfg.data_dir, "codex", 0))
    assert "no such request" in other.slip_status(req["request_id"])["error"]


def test_helpers_reject_bad_repo_and_encode_paths(stack):
    client, gh, cfg_path, *_ = stack
    approve(cfg_path, client.request_slip([REPO], "read", preset="read")["request_id"])
    with pytest.raises(ValueError):
        client.read_file("acme/../victim", "x")
    assert client.read_file(REPO, "README.md?ref=other#")["status"] == 404
    assert any("README.md%3Fref%3Dother%23" in c["path"] for c in gh.calls)


def test_agent_cannot_reach_warden_endpoints_through_github_tool(stack):
    client, *_ = stack
    assert client.github("GET", "/_warden/slip")["decision"] == "deny"


def test_tools_over_mcp_in_process(stack):
    client, *_ = stack

    async def go():
        async with Client(build_server(client)) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            r = await c.call_tool("request_slip", {"repos": [REPO], "reason": "fix weak hashes"})
            bad = await c.call_tool("request_slip", {"repos": [REPO], "reason": "x", "preset": "root"})
            return names, json.loads(r.content[0].text), json.loads(bad.content[0].text)

    names, req, bad = asyncio.run(go())
    assert {"request_slip", "slip_status", "github", "read_file", "write_file", "create_branch",
            "open_pull_request", "receipts_verify"} <= names
    assert req["status"] == "pending" and "warden slip approve" in req["next"]
    assert "unknown preset" in bad["error"]


def test_mcp_over_stdio_needs_only_proxy_and_token(stack, tmp_path):
    """The way a real agent connects: no Warden config, keys or data, just the proxy and a token."""
    client, _, _, _, port = stack
    empty_home = tmp_path / "agent-home"
    empty_home.mkdir()
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "warden.cli", "mcp", "--proxy-host", "127.0.0.1", "--proxy-port", str(port)],
        env={"PATH": os.environ["PATH"], "HOME": str(empty_home), "WARDEN_AGENT_TOKEN": client._token},
        cwd=str(empty_home),
    )

    async def go():
        async with Client(params) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            r = await c.call_tool("slip_status", {})
            return names, json.loads(r.content[0].text)

    names, status = asyncio.run(go())
    assert "github" in names and status["status"] == "none"


def test_rotate_does_not_reenable_and_enable_does_not_restore_slips(stack):
    client, gh, cfg_path, cfg, port = stack
    approve(cfg_path, client.request_slip([REPO], "read", preset="read")["request_id"])
    assert main(["--config", cfg_path, "agent", "disable", AGENT, "--by", "alice@example.com"]) == 0
    rotated = WardenAgentClient("127.0.0.1", port, agents.add_agent(cfg.data_dir, AGENT, 2, rotate=True))
    assert rotated.read_file(REPO, "README.md")["status"] == 401  # still killed
    assert main(["--config", cfg_path, "agent", "enable", AGENT]) == 0
    assert rotated.slip_status()["status"] == "none"  # old slips stay revoked


def test_cannot_approve_for_disabled_agent(stack):
    client, gh, cfg_path, cfg, port = stack
    req = client.request_slip([REPO], "read", preset="read")
    assert main(["--config", cfg_path, "agent", "disable", AGENT, "--by", "alice@example.com"]) == 0
    assert main(["--config", cfg_path, "slip", "approve", req["request_id"], "--issuer", "alice@example.com", "--yes"]) != 0


def test_unauthenticated_body_is_not_read(stack):
    import socket as _s
    _, _, _, _, port = stack
    sock = _s.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(b"POST /_warden/requests HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n")
    reply = sock.recv(200)  # answered at once, without waiting for the 1 MB body
    sock.close()
    assert b" 401 " in reply


@pytest.mark.parametrize("auth", ["", "wag_unknown", "legitimate"])
def test_raw_slip_and_identity_headers_are_never_credentials(stack, auth):
    from warden.slips import Slip

    client, gh, cfg_path, cfg, port = stack
    approve(cfg_path, client.request_slip([REPO], "inspect", preset="read")["request_id"])
    slip = Slip.from_dict(json.loads(next(cfg.slips_dir.glob("*.json")).read_text()))
    headers = {"X-Warden-Slip": slip.to_token(), "X-Warden-Agent": slip.agent_id}
    if auth:
        headers["Authorization"] = "Bearer " + (client._token if auth == "legitimate" else auth)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", f"/repos/{REPO}/pulls", headers=headers)
        assert conn.getresponse().status == 401 and not gh.calls
    finally:
        conn.close()
