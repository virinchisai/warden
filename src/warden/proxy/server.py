"""HTTP proxy in front of the GitHub REST API.

Only a registered agent bearer token authenticates a request. The proxy selects
the approved slip from local storage and supplies its own upstream credential.
"""

import http.client
import json
import socket
import ssl
import sys
import threading
from collections.abc import Callable
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

from warden.transport import listener_host

from . import routes
from .enforce import Enforcer, Outcome

MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_WORKERS = 32
TIMEOUT_SECONDS = 30
# Only these request headers reach GitHub; everything else (Authorization, X-Warden-*,
# Cookie, method overrides, hop-by-hop) is dropped.
FORWARD_REQUEST_HEADERS = ("Accept", "Content-Type", "User-Agent", "X-GitHub-Api-Version", "If-None-Match", "If-Modified-Since")
DROP_RESPONSE_HEADERS = {"connection", "keep-alive", "transfer-encoding", "content-length", "proxy-authenticate", "upgrade"}
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _parse_upstream(upstream: str) -> SplitResult:
    u = urlsplit(upstream)
    if u.scheme not in ("https", "http") or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError(f"upstream must be an http(s) URL: {upstream!r}")
    if u.scheme == "http" and u.hostname not in LOOPBACK:
        raise ValueError(f"refusing plain-http upstream {upstream!r}: the GitHub token would travel unencrypted")
    return u


def _request(u: SplitResult, method: str, path: str, headers: dict, body: bytes | None):
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(u.hostname, u.port, timeout=TIMEOUT_SECONDS)
    try:
        conn.request(method, u.path.rstrip("/") + path, body=body, headers=headers)
        resp = conn.getresponse()
        response = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(response) > MAX_RESPONSE_BYTES or resp.length:
            raise ValueError("oversized or incomplete upstream response")
        return resp.status, resp.getheaders(), response
    finally:
        conn.close()


Token = str | None | Callable[[str, str], str]  # a fixed token, none, or a provider (e.g. GitHub App) called per request
RecordResult = Callable[[str, int, str], None]


def _auth(token: Token, repo: str, action: str) -> dict:
    value = token(repo, action) if callable(token) else token
    if callable(token) and not value:
        raise ValueError("GitHub App did not supply a token")
    return {"Authorization": f"Bearer {value}"} if value else {}


def pr_base_lookup(upstream: str, token: Token) -> Callable[[str, int], str | None]:
    """Return a function giving a PR's base branch from upstream, or None if unknown."""
    u = _parse_upstream(upstream)

    def lookup(repo: str, number: int) -> str | None:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "warden-proxy", **_auth(token, repo, "pulls:read")}
        status, _, body = _request(u, "GET", f"/repos/{repo}/pulls/{number}", headers, None)
        if status != 200:
            return None
        ref = json.loads(body).get("base", {}).get("ref")
        return ref if isinstance(ref, str) else None

    return lookup


def source_lookup(upstream: str, token: Token, branch: str) -> Callable[[str], str | None]:
    u = _parse_upstream(upstream)

    def lookup(repo):
        try:
            headers = {"Accept": "application/vnd.github+json", "User-Agent": "warden-proxy", **_auth(token, repo, "contents:read")}
            status, _, raw = _request(u, "GET", f"/repos/{repo}/git/ref/heads/{branch}", headers, None)
            data = json.loads(raw)
            if status == 200 and data["ref"] == f"refs/heads/{branch}":
                return data["object"]["sha"]
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            pass
        return None

    return lookup


def log_outcome(outcome: Outcome) -> None:
    print(json.dumps(outcome.to_record()), file=sys.stderr, flush=True)


def make_server(
    host: str,
    port: int,
    enforcer: Enforcer,
    upstream: str,
    token: Token,
    on_outcome: Callable[[Outcome], RecordResult | None] = log_outcome,
    agent_api=None,
    *,
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
) -> ThreadingHTTPServer:
    """Build (not start) the proxy. `on_outcome` must record every decision; if it
    raises, the request is refused, so nothing is forwarded unrecorded."""
    u = _parse_upstream(upstream)
    host = listener_host(host, tls_cert, tls_key)
    context = None
    if tls_cert is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls_cert, tls_key, password=b"")

    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        daemon_threads = False  # drain in-flight requests before marking a clean shutdown

        slots = threading.BoundedSemaphore(MAX_WORKERS)
        request_queue_size = 64

        def process_request(self, request, client_address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self.slots.release()
                raise

        def server_close(self):
            super().server_close()
            if enforcer is not None:
                enforcer.close()

        def process_request_thread(self, request, client_address):
            try:
                self._serve_client(request, client_address)
            finally:
                self.slots.release()

        def _serve_client(self, request, client_address):
            # A slow handshake must not block acceptance of other connections.
            if context is not None:
                try:
                    request.settimeout(TIMEOUT_SECONDS)
                    request = context.wrap_socket(request, server_side=True)
                except OSError:
                    request.close()
                    return
            super().process_request_thread(request, client_address)

    # Fixed stripes serialize the same PR without retaining an unbounded set
    # of attacker-controlled PR numbers. Collisions only reduce concurrency.
    pr_locks = [threading.Lock() for _ in range(256)]

    def lock_for(method: str, path: str):
        route = routes.match(method, path, {})
        if route is None or route.pr_number is None:
            return nullcontext()
        return pr_locks[hash((route.repo.lower(), route.pr_number)) % len(pr_locks)]

    class Handler(BaseHTTPRequestHandler):
        server_version = "warden-proxy"
        timeout = 30  # a client that trickles its body cannot hold a thread forever

        def log_message(self, fmt, *args):  # decisions are logged by on_outcome instead
            pass

        def _send(self, status: int, headers, body: bytes, outcome: Outcome | None = None):
            self.send_response(status)
            for k, v in headers:
                if k.lower() not in DROP_RESPONSE_HEADERS and not k.lower().startswith("x-warden-"):
                    self.send_header(k, v)
            if outcome is not None:
                self.send_header("X-Warden-Decision", "allow" if outcome.decision.allowed else "deny")
                rule = outcome.decision.rule
                self.send_header("X-Warden-Rule", rule if rule.isascii() and rule.isprintable() else "see-receipt")
                if outcome.slip:
                    self.send_header("X-Warden-Slip-Id", outcome.slip.slip_id)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _refuse(self, status: int, record: dict, outcome: Outcome | None = None):
            body = json.dumps({"message": "Blocked by Warden", "warden": record}).encode()
            self._send(status, [("Content-Type", "application/json")], body, outcome)

        def _handle(self):
            if enforcer.halted.is_set():
                return self._refuse(503, {"decision": "deny", "rule": "storage-failure", "reason": "proxy halted"})
            try:
                self._dispatch()
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                self.close_connection = True
                return self._refuse(503, {"decision": "deny", "rule": "storage-failure",
                                          "reason": "could not verify local state"})

        def _dispatch(self):
            if "Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) > 1:
                return self._refuse(411, {"decision": "deny", "rule": "bad-request", "reason": "unsupported request framing"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_BODY_BYTES:
                return self._refuse(413, {"decision": "deny", "rule": "bad-request", "reason": "missing, bad or too large Content-Length"})
            auth = self.headers.get_all("Authorization", [])
            if (agent_api is None or len(auth) != 1 or not auth[0].startswith("Bearer wag_")
                    or "X-Warden-Slip" in self.headers or "X-Warden-Agent" in self.headers):
                self.close_connection = True
                return self._refuse(401, {"decision": "deny", "rule": "agent-auth", "reason": "agent token required"})
            agent_id, why = agent_api.agent_for(auth[0])
            if agent_id is None:
                self.close_connection = True
                return self._refuse(401, {"decision": "deny", "rule": "agent-auth", "reason": why})
            if self.path.startswith("/_warden/") and length > 65536:
                return self._refuse(413, {"decision": "deny", "rule": "bad-request", "reason": "oversized request"})
            if length and (self.command == "GET" or self.headers.get_content_type() != "application/json"
                           or len(self.headers.get_all("Content-Type", [])) != 1):
                return self._refuse(400, {"decision": "deny", "rule": "bad-request", "reason": "expected JSON"})
            body = self.rfile.read(length)
            if len(body) != length:
                return self._refuse(400, {"decision": "deny", "rule": "bad-request", "reason": "incomplete body"})
            if self.path.startswith("/_warden/"):
                status, obj = agent_api.handle(self.command, self.path, agent_id, body)
                return self._send(status, [("Content-Type", "application/json")], json.dumps(obj).encode())
            slip_token = agent_api.slip_token_for(agent_id)
            with lock_for(self.command, self.path):
                self._decide_and_forward(body, slip_token, agent_id)

        def _decide_and_forward(self, body: bytes, slip_token, agent_id):
            outcome = enforcer.decide(self.command, self.path, slip_token, agent_id, body)
            try:
                finish = on_outcome(outcome)
            except Exception:
                enforcer.halted.set()
                record = {**outcome.to_record(), "decision": "deny", "reason": "decision could not be recorded"}
                return self._refuse(500, record)
            if not outcome.decision.allowed:
                return self._refuse(403, outcome.to_record(), outcome)
            headers = {k: self.headers[k] for k in FORWARD_REQUEST_HEADERS if self.headers.get(k)}
            if body:
                headers["Content-Type"] = "application/json"
            state, status, request_id = "not-sent", 0, ""
            error, error_status = "", 502
            try:
                headers.update(_auth(token, outcome.repo, outcome.action))
                if (agent_api.agent_for(self.headers.get("Authorization"))[0] != agent_id
                        or not enforcer.still_active(outcome.slip)):
                    error, error_status = "permission no longer active before forwarding", 403
                else:
                    state = "unknown"
                    status, resp_headers, resp_body = _request(u, self.command, self.path, headers, body or None)
                    state = "success" if 200 <= status < 300 else "http-error" if status >= 400 else "redirect"
                    request_id = next((v[:128] for k, v in resp_headers if k.lower() == "x-github-request-id"), "")
            except (OSError, ValueError, http.client.HTTPException) as e:
                if state == "not-sent":
                    error = "upstream authentication or state check failed before forwarding"
                else:
                    state = "timeout" if isinstance(e, TimeoutError) else "unknown"
                    error = f"upstream {state}. Check GitHub before retrying"
            try:
                if finish is not None:
                    finish(state, status, request_id)
            except Exception:
                enforcer.halted.set()
                error = "could not record the upstream result. Proxy halted. Check GitHub before retrying"
                error_status = 503
            if error:
                # The decision was allowed. A transport failure does not establish whether a write landed.
                record = {"decision": "error", "rule": "upstream-result", "reason": error}
                payload = json.dumps({"message": error, "warden": record}).encode()
                return self._send(error_status, [("Content-Type", "application/json")], payload, outcome)
            self._send(status, resp_headers, resp_body, outcome)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

    return Server((host, port), Handler)
