"""Live proxy against a local fake GitHub: forwarding, token handling, blocking."""

import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from warden import signer
from warden.proxy import Enforcer, make_server
from warden.proxy.server import pr_base_lookup
from warden.proxy.agent_api import AgentAPI
from warden.slips import Rule, Scope, agents, issue_slip, new_key, requests, store

SCOPE = Scope(
    repos=("acme/api",),
    allow=("pulls:create", "pulls:merge", "pulls:read"),
    deny=(Rule("pulls:merge", {"base": "main"}),),
)


class FakeGitHub(BaseHTTPRequestHandler):
    calls: list = []

    def log_message(self, *a):
        pass

    def _reply(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.calls.append((self.command, self.path, dict(self.headers), self.rfile.read(n)))

    def do_GET(self):
        self._record()
        bases = {"/repos/acme/api/pulls/1": "main", "/repos/acme/api/pulls/2": "dev"}
        if self.path in bases:
            return self._reply(200, {"number": int(self.path[-1]), "base": {"ref": bases[self.path]}})
        self._reply(404, {"message": "Not Found"})

    def do_POST(self):
        self._record()
        self._reply(201, {"number": 3})

    def do_PUT(self):
        self._record()
        self._reply(200, {"merged": True})

    def do_PATCH(self):
        self._record()
        self._reply(200, {"number": 1})


def register(data, slip):
    token = agents.add_agent(data, slip.agent_id, 0)
    req = requests.create_request(data / "requests", slip.agent_id, list(slip.scope.repos), None,
                                  list(slip.scope.allow), [], 600, "test", slip.issued_at)
    store.save_slip(data / "slips", slip)
    requests.decide_request(data / "requests", req["request_id"], "approved", slip.issuer, slip.issued_at, slip.slip_id)
    return token, AgentAPI(data, data / "keys", data / "receipts.jsonl", "warden-proxy")


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def setup(tmp_path):
    FakeGitHub.calls = []
    upstream = serve(ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub))
    up_url = f"http://127.0.0.1:{upstream.server_port}"

    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, 0)
    store.save_key(tmp_path / "keys", key, priv)
    import time

    slip = issue_slip("claude-code", key, priv, SCOPE, 600, int(time.time()))
    token, api = register(tmp_path, slip)
    outcomes = []
    enforcer = Enforcer(tmp_path / "keys", tmp_path / "rev.jsonl", pr_base_lookup(up_url, "real-token"), approvers=frozenset({"alice@example.com"}))
    proxy = serve(make_server("127.0.0.1", 0, enforcer, up_url, "real-token", outcomes.append, api))
    yield proxy.server_port, token, outcomes
    proxy.shutdown()
    upstream.shutdown()


def call(port, method, path, token=None, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Content-Type": "application/json", **(headers or {})}
    if token:
        h["Authorization"] = f"Bearer {token}"
    conn.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
    r = conn.getresponse()
    return r.status, dict(r.getheaders()), json.loads(r.read() or b"null")


def test_open_pr_forwarded_with_real_token_and_without_slip(setup):
    port, token, outcomes = setup
    status, headers, body = call(port, "POST", "/repos/acme/api/pulls", token,
                                 {"title": "fix", "head": "fix", "base": "main"},
                                 {"Cookie": "agent-supplied"})
    assert status == 201 and body == {"number": 3}
    assert headers["X-Warden-Decision"] == "allow" and headers["X-Warden-Slip-Id"] == outcomes[-1].slip.slip_id
    method, path, fwd_headers, fwd_body = FakeGitHub.calls[-1]
    assert (method, path) == ("POST", "/repos/acme/api/pulls")
    assert fwd_headers["Authorization"] == "Bearer real-token" and "Cookie" not in fwd_headers
    assert not any(k.lower().startswith("x-warden") for k in fwd_headers)
    assert json.loads(fwd_body)["title"] == "fix"
    assert outcomes[-1].decision.allowed


def test_merge_to_main_blocked_and_never_forwarded(setup):
    port, token, outcomes = setup
    status, headers, body = call(port, "PUT", "/repos/acme/api/pulls/1/merge", token, {})
    assert status == 403 and headers["X-Warden-Decision"] == "deny"
    assert body["warden"]["rule"] == "deny[0]:pulls:merge base=main"
    assert body["warden"]["slip_id"] == outcomes[-1].slip.slip_id
    assert [c[:2] for c in FakeGitHub.calls] == [("GET", "/repos/acme/api/pulls/1")]  # base lookup only
    assert not outcomes[-1].decision.allowed


def test_merge_to_dev_forwarded(setup):
    port, token, _ = setup
    status, _, body = call(port, "PUT", "/repos/acme/api/pulls/2/merge", token, {})
    assert status == 200 and body == {"merged": True}


def test_retarget_race_is_serialised(tmp_path):
    """Merge decision and forward hold the PR lock, so a concurrent base change cannot slip in between."""
    import time

    events = []
    gate = threading.Event()

    def slow_lookup(repo, n):
        events.append("lookup-start")
        gate.wait(2)
        events.append("lookup-end")
        return "dev"

    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, 0)
    store.save_key(tmp_path / "keys", key, priv)
    scope = Scope(("acme/api",), ("pulls:update", "pulls:merge"), (Rule("pulls:merge", {"base": "main"}),))
    slip = issue_slip("claude-code", key, priv, scope, 600, int(time.time()))
    FakeGitHub.calls = []
    upstream = serve(ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub))
    token, api = register(tmp_path, slip)
    enforcer = Enforcer(tmp_path / "keys", tmp_path / "rev.jsonl", slow_lookup, approvers=frozenset({"alice@example.com"}))
    proxy = serve(make_server("127.0.0.1", 0, enforcer, f"http://127.0.0.1:{upstream.server_port}", "t",
                              lambda o: events.append(o.action), api))
    try:
        merge = threading.Thread(target=call, args=(proxy.server_port, "PUT", "/repos/acme/api/pulls/1/merge", token, {}))
        merge.start()
        while "lookup-start" not in events:
            time.sleep(0.01)
        retarget = threading.Thread(target=call, args=(proxy.server_port, "PATCH", "/repos/acme/api/pulls/1", token, {"base": "main"}))
        retarget.start()
        time.sleep(0.2)
        assert "pulls:update" not in events  # blocked behind the merge's lock
        gate.set()
        merge.join(5)
        retarget.join(5)
        assert events == ["lookup-start", "lookup-end", "pulls:merge", "pulls:update"]
    finally:
        proxy.shutdown()
        upstream.shutdown()


def test_no_auth_blocked(setup):
    port, _, _ = setup
    status, _, body = call(port, "GET", "/repos/acme/api/pulls")
    assert status == 401 and body["warden"]["rule"] == "agent-auth"
    assert FakeGitHub.calls == []


def test_unknown_route_blocked(setup):
    port, token, _ = setup
    status, _, body = call(port, "DELETE", "/repos/acme/api", token)
    assert status == 403 and body["warden"]["rule"] == "unknown-route"
    assert FakeGitHub.calls == []


def test_recorder_failure_blocks_request(tmp_path, setup):
    _, token, _ = setup
    enforcer = Enforcer(tmp_path / "keys", tmp_path / "rev.jsonl", lambda r, n: None, approvers=frozenset({"alice@example.com"}))

    api = AgentAPI(tmp_path, tmp_path / "keys", tmp_path / "receipts.jsonl", "warden-proxy")

    def broken(outcome):
        raise OSError("disk full")

    proxy = serve(make_server("127.0.0.1", 0, enforcer, "http://127.0.0.1:9", "t", broken, api))
    try:
        status, _, body = call(proxy.server_port, "GET", "/repos/acme/api/pulls", token)
        assert status == 500 and "could not be recorded" in body["warden"]["reason"]
    finally:
        proxy.shutdown()


def test_plain_http_upstream_refused_unless_loopback():
    with pytest.raises(ValueError):
        make_server("127.0.0.1", 0, None, "http://api.github.com", "t", print)


def test_cli_proxy_writes_verifiable_receipts(tmp_path):
    """build_proxy wires the enforcer to the receipt log: every call gets a receipt."""
    from warden import config as config_mod
    from warden.cli import build_proxy
    from warden.receipts import verify_log

    FakeGitHub.calls = []
    upstream = serve(ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub))
    cfg = config_mod.Config(keys_dir=tmp_path / "keys", data_dir=tmp_path / "data",
                            approvers=frozenset({"alice@example.com"}), upstream=f"http://127.0.0.1:{upstream.server_port}", proxy_port=0)
    import time

    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, 0)
    store.save_key(cfg.keys_dir, key, priv)
    pkey, ppriv = new_key("warden-proxy", signer.DEFAULT_ALG, 0)
    store.save_key(cfg.keys_dir, pkey, ppriv)
    slip = issue_slip("claude-code", key, priv, SCOPE, 600, int(time.time()))

    token, _ = register(cfg.data_dir, slip)
    server, log = build_proxy(cfg, token="real-token", quiet=True)
    serve(server)
    try:
        assert call(server.server_port, "POST", "/repos/acme/api/pulls", token, {"base": "main", "head": "x"})[0] == 201
        assert call(server.server_port, "PUT", "/repos/acme/api/pulls/1/merge", token, {})[0] == 403
    finally:
        server.shutdown()
        log.close()
        upstream.shutdown()

    rows = [json.loads(x) for x in cfg.receipts_path.read_text().splitlines()]
    assert [(r["decision"], r["action"]) for r in rows] == [
        ("allow", "pulls:create"), ("result", "pulls:create"), ("deny", "pulls:merge")]
    assert rows[1]["context"] == {"decision_hash": rows[0]["hash"], "state": "success", "http_status": 201}
    assert all(r["issuer"] == "alice@example.com" and r["slip_id"] == slip.slip_id for r in rows)
    assert verify_log(cfg.receipts_path, store.load_keyring(cfg.keys_dir), cfg.receipt_signer).ok


def test_build_proxy_needs_receipt_key(tmp_path):
    from warden import config as config_mod
    from warden.cli import CliError, build_proxy

    cfg = config_mod.Config(keys_dir=tmp_path / "keys", data_dir=tmp_path / "data", upstream="https://x.example")
    with pytest.raises(CliError, match="warden-proxy"):
        build_proxy(cfg, token=None)
