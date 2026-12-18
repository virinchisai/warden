"""MCP server: how AI agents find and use Warden.

It is a thin client of the running `warden proxy`. It holds only the proxy address
and this agent's token (from `warden agent add`): no slips, keys or GitHub
credentials. The proxy authenticates the agent, picks its slip, decides, records
and forwards.
stdout carries the MCP protocol, so nothing here prints.
"""

import base64
import binascii
import json
import re
import ssl
from pathlib import Path
from urllib.parse import quote

from mcp.server.mcpserver import MCPServer

from warden.slips import PRESETS
from warden.transport import ProxyEndpoint

INSTRUCTIONS = """Warden controls this agent's GitHub access. You have no GitHub token; every GitHub call
must go through these tools, and each one is checked against a permission slip a human signed.
1. Call request_slip with the repos, a preset ('fix' = read, push only to warden/* branches, open PRs,
   never merge; 'read' = read only) and a one-line reason. Then tell the human the request_id and
   the next step returned by Warden, then wait for their approval.
2. Call slip_status until the slip is active.
3. Use read_file, create_branch, write_file, open_pull_request, or github for other REST calls.
A blocked call returns the rule and reason. Some rules are tripwires: hitting one revokes the slip,
so do not retry blocked high-risk actions (merging, changing .github/, writing outside warden/*, approving reviews)."""

MAX_DECODED = 200_000
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _repo(repo: str) -> str:
    if not isinstance(repo, str) or not _REPO.fullmatch(repo) or any(p in (".", "..") for p in repo.split("/")):
        raise ValueError(f"repo must be 'owner/name', got {repo!r}")
    return repo


def _q(value: str) -> str:
    """Percent-encode a path or ref so it cannot add path segments or query parameters."""
    return quote(value, safe="/") if "/" in value else quote(value, safe="")


class WardenAgentClient:
    """The logic behind the tools; plain Python so it can be tested without MCP.

    Holds only the proxy address and this agent's token: no slips, keys or GitHub credentials.
    """

    def __init__(self, proxy_host: str, proxy_port: int, agent_token: str, *,
                 tls: bool = False, ca_file: Path | None = None):
        self.proxy = ProxyEndpoint(proxy_host, proxy_port, tls=tls, ca_file=ca_file)
        self._token = agent_token

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        headers = {"Authorization": f"Bearer {self._token}", "User-Agent": "warden-mcp",
                   "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn = self.proxy.connection()
        try:
            conn.request(method.upper(), path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw, decision = resp.read(), resp.getheader("X-Warden-Decision", "")
        except ssl.SSLCertVerificationError as e:
            return {"status": 0, "decision": "error",
                    "reason": f"proxy certificate verification failed for {self.proxy.host}: {e.verify_message}"}
        except OSError as e:
            return {"status": 0, "decision": "error",
                    "reason": f"cannot reach the Warden proxy at {self.proxy.host}:{self.proxy.port}: {e}"}
        finally:
            conn.close()
        try:
            data = json.loads(raw) if raw else None
        except ValueError:
            data = raw[:2000].decode(errors="replace")
        return {"status": resp.status, "decision": decision, "data": data}

    # --- slips (served by the proxy) ---------------------------------------
    def request_slip(self, repos: list[str], reason: str, preset: str = "fix", allow: list[str] | None = None,
                     ttl_seconds: int = 900) -> dict:
        r = self._call("POST", "/_warden/requests",
                       {"repos": repos, "reason": reason, "preset": preset, "allow": allow or [], "ttl_seconds": ttl_seconds})
        return _api_result(r)

    def slip_status(self, request_id: str = "") -> dict:
        if request_id and not re.fullmatch(r"[0-9a-f]{32}", request_id):
            return {"error": "bad request_id"}
        return _api_result(self._call("GET", f"/_warden/requests/{request_id}" if request_id else "/_warden/slip"))

    def receipts_verify(self) -> dict:
        return _api_result(self._call("GET", "/_warden/receipts/verify"))

    # --- GitHub through the proxy ------------------------------------------
    def github(self, method: str, path: str, body: dict | None = None) -> dict:
        if not path.startswith("/"):
            path = "/" + path
        if path.startswith("/_warden/"):
            return {"status": 0, "decision": "deny", "reason": "use the slip tools for Warden endpoints"}
        r = self._call(method, path, body)
        out = {"status": r["status"], "decision": r["decision"] or ("error" if r["status"] == 0 else "")}
        data = r.get("data")
        if isinstance(data, dict) and "warden" in data:
            out.update({k: data["warden"].get(k) for k in ("decision", "rule", "reason")})
        elif "reason" in r:
            out["reason"] = r["reason"]
        else:
            out["body"] = _with_decoded(data)
        return out

    def read_file(self, repo: str, path: str, ref: str = "") -> dict:
        q = f"?ref={quote(ref, safe='')}" if ref else ""
        r = self.github("GET", f"/repos/{_repo(repo)}/contents/{_q(path)}{q}")
        if r.get("status") == 200 and isinstance(r.get("body"), dict):
            b = r["body"]
            return {"status": 200, "path": b.get("path"), "sha": b.get("sha"), "text": b.get("decoded_content")}
        return r

    def write_file(self, repo: str, path: str, branch: str, text: str, message: str) -> dict:
        """Create or update one file on a branch (base64 handled here)."""
        base = f"/repos/{_repo(repo)}/contents/{_q(path)}"
        current = self.github("GET", f"{base}?ref={quote(branch, safe='')}")
        body = {"message": message, "branch": branch, "content": base64.b64encode(text.encode()).decode()}
        if current.get("status") == 200 and isinstance(current.get("body"), dict):
            body["sha"] = current["body"].get("sha")
        return self.github("PUT", base, body)

    def create_branch(self, repo: str, branch: str, from_branch: str = "main") -> dict:
        ref = self.github("GET", f"/repos/{_repo(repo)}/git/ref/heads/{from_branch}")
        if ref.get("status") != 200 or not isinstance(ref.get("body"), dict):
            return ref
        sha = ref["body"].get("object", {}).get("sha")
        return self.github("POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})

    def open_pull_request(self, repo: str, head: str, base: str, title: str, body: str = "") -> dict:
        return self.github("POST", f"/repos/{_repo(repo)}/pulls", {"title": title, "head": head, "base": base, "body": body})

def _api_result(r: dict) -> dict:
    data = r.get("data")
    if isinstance(data, dict) and "warden" in data:  # refused by the proxy (e.g. bad agent token)
        return {"error": data["warden"].get("reason"), "status": r["status"]}
    if r["status"] == 0:
        return {"error": r.get("reason")}
    return data if isinstance(data, dict) else {"error": f"unexpected response {r['status']}"}


def _with_decoded(data):
    """Add 'decoded_content' to GitHub file responses so agents need not decode base64."""
    if isinstance(data, dict) and data.get("encoding") == "base64" and isinstance(data.get("content"), str):
        try:
            text = base64.b64decode(data["content"]).decode()
        except (binascii.Error, UnicodeDecodeError):
            return data
        if len(text) <= MAX_DECODED:
            data = {**data, "decoded_content": text}
    return data


def build_server(client: WardenAgentClient) -> MCPServer:
    server = MCPServer(name="warden", instructions=INSTRUCTIONS, version="0.2.0")

    @server.tool()
    def request_slip(repos: list[str], reason: str, preset: str = "fix", allow: list[str] | None = None,
                     ttl_seconds: int = 900) -> dict:
        """Ask a human for a permission slip. Presets: fix (read, push to warden/* branches, open PRs,
        never merge), read (read only). Returns a request_id; a human must approve it."""
        return _guard(lambda: client.request_slip(repos, reason, preset, allow, ttl_seconds))

    @server.tool()
    def slip_status(request_id: str = "") -> dict:
        """Status of a slip request, or of this agent's active slip when request_id is empty."""
        return _guard(lambda: client.slip_status(request_id))

    @server.tool()
    def github(method: str, path: str, body: dict | None = None) -> dict:
        """Call the GitHub REST API (e.g. GET /repos/o/r/pulls) through Warden. Blocked calls return
        the rule and reason; do not retry them."""
        return _guard(lambda: client.github(method, path, body))

    @server.tool()
    def read_file(repo: str, path: str, ref: str = "") -> dict:
        """Read a text file from a repo (owner/name), optionally at a branch or commit."""
        return _guard(lambda: client.read_file(repo, path, ref))

    @server.tool()
    def create_branch(repo: str, branch: str, from_branch: str = "main") -> dict:
        """Create a branch. With the fix preset only warden/* branches are allowed."""
        return _guard(lambda: client.create_branch(repo, branch, from_branch))

    @server.tool()
    def write_file(repo: str, path: str, branch: str, text: str, message: str) -> dict:
        """Create or update one text file on a branch, as one commit."""
        return _guard(lambda: client.write_file(repo, path, branch, text, message))

    @server.tool()
    def open_pull_request(repo: str, head: str, base: str, title: str, body: str = "") -> dict:
        """Open a pull request from head into base."""
        return _guard(lambda: client.open_pull_request(repo, head, base, title, body))

    @server.tool()
    def receipts_verify() -> dict:
        """Verify Warden's signed, hash-chained receipt log."""
        return _guard(client.receipts_verify)

    return server


def _guard(fn) -> dict:
    try:
        return fn()
    except (ValueError, OSError) as e:
        return {"error": str(e)}


__all__ = ["PRESETS", "WardenAgentClient", "build_server"]
