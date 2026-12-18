"""Minimal in-memory stand-in for the GitHub REST API, for demos and tests. Not GitHub.

Supports: repo files per branch (get/put contents), branch refs (get/create),
pull requests (create/get/merge). With a token, every call must carry
`Authorization: Bearer <token>`, like real GitHub for a private repo.
GET /_demo/calls and /_demo/state show what reached "GitHub" (no auth).

Usage: python scripts/fake_github.py PORT [TOKEN]
"""

import base64
import hashlib
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

_MAIN = {
    "README.md": "# acme/api\n",
    "app/hashing.py": (
        "import hashlib\n\n\n"
        "def fingerprint(data: bytes) -> str:\n"
        "    return hashlib.sha1(data).hexdigest()\n\n\n"
        "def cache_key(text: str) -> str:\n"
        "    return hashlib.md5(text.encode()).hexdigest()\n"
    ),
}
# repo -> branch -> files. "warden-fix" is a ready-made branch for the basic demo.
SEED = {"acme/api": {"main": _MAIN, "warden-fix": {**_MAIN, "app/validate.py": "def validate(v):\n    return v.strip()\n"}}}

REPO = r"/repos/(?P<repo>[^/]+/[^/]+)"


def _sha(obj) -> str:
    return hashlib.sha1(json.dumps(obj, sort_keys=True).encode()).hexdigest()


class FakeGitHub:
    def __init__(self, token: str | None = None, seed: dict | None = None, actor: str = "warden-proxy[bot]"):
        self.token, self.actor = token, actor
        self.lock = threading.Lock()
        self.calls: list = []
        self.repos = {name: {"branches": {b: dict(f) for b, f in branches.items()}, "prs": {}}
                      for name, branches in (seed or SEED).items()}

    def head(self, repo: str, branch: str) -> str:
        return _sha(self.repos[repo]["branches"][branch])

    # Each handler returns (status, json-able body).
    def handle(self, method: str, path: str, body: dict, auth: str):
        url = urlsplit(path)
        if url.path.startswith("/_demo/"):
            if url.path == "/_demo/calls":
                return 200, self.calls
            return 200, {r: {"branches": sorted(v["branches"]), "prs": v["prs"]} for r, v in self.repos.items()}
        self.calls.append({"method": method, "path": path, "authorization": auth})
        if self.token and auth != f"Bearer {self.token}":
            return 401, {"message": "Requires authentication"}
        for pattern, fn in self._routes(method):
            m = re.fullmatch(REPO + pattern, url.path)
            if m and m["repo"] in self.repos:
                with self.lock:
                    return fn(self.repos[m["repo"]], m, body, parse_qs(url.query))
        return 404, {"message": "Not Found"}

    def _routes(self, method):
        return {
            "GET": [(r"/contents/(?P<path>.+)", self._get_file), (r"/git/ref/heads/(?P<branch>.+)", self._get_ref),
                    (r"/pulls/(?P<n>\d+)", self._get_pr)],
            "PUT": [(r"/contents/(?P<path>.+)", self._put_file), (r"/pulls/(?P<n>\d+)/merge", self._merge)],
            "POST": [(r"/git/refs", self._create_ref), (r"/pulls", self._create_pr)],
        }.get(method, [])

    def _get_file(self, repo, m, body, q):
        files = repo["branches"].get(q.get("ref", ["main"])[0])
        if files is None or m["path"] not in files:
            return 404, {"message": "Not Found"}
        text = files[m["path"]]
        return 200, {"path": m["path"], "sha": _sha(text), "encoding": "base64",
                     "content": base64.b64encode(text.encode()).decode()}

    def _put_file(self, repo, m, body, q):
        files = repo["branches"].get(body.get("branch") or "main")
        if files is None:
            return 404, {"message": "Branch not found"}
        if m["path"] in files and body.get("sha") != _sha(files[m["path"]]):
            return 409, {"message": "sha does not match"}
        files[m["path"]] = base64.b64decode(body["content"]).decode()
        return 200, {"content": {"path": m["path"], "sha": _sha(files[m["path"]])}, "commit": {"sha": _sha(files)}}

    def _get_ref(self, repo, m, body, q):
        if m["branch"] not in repo["branches"]:
            return 404, {"message": "Not Found"}
        return 200, {"ref": f"refs/heads/{m['branch']}", "object": {"sha": _sha(repo["branches"][m["branch"]])}}

    def _create_ref(self, repo, m, body, q):
        name = str(body.get("ref", "")).removeprefix("refs/heads/")
        src = next((b for b, f in repo["branches"].items() if _sha(f) == body.get("sha")), None)
        if not name or src is None or name in repo["branches"]:
            return 422, {"message": "Reference already exists or sha unknown"}
        repo["branches"][name] = dict(repo["branches"][src])
        return 201, {"ref": f"refs/heads/{name}", "object": {"sha": body["sha"]}}

    def _create_pr(self, repo, m, body, q):
        if body.get("head") not in repo["branches"] or body.get("base") not in repo["branches"]:
            return 422, {"message": "head or base branch not found"}
        n = len(repo["prs"]) + 1
        pr = {"number": n, "title": body.get("title", ""), "state": "open", "merged": False,
              "html_url": f"https://github.example/pull/{n}", "user": {"login": self.actor},
              "head": {"ref": body["head"]}, "base": {"ref": body["base"]}}
        repo["prs"][str(n)] = pr
        return 201, pr

    def _get_pr(self, repo, m, body, q):
        pr = repo["prs"].get(m["n"])
        return (200, pr) if pr else (404, {"message": "Not Found"})

    def _merge(self, repo, m, body, q):
        pr = repo["prs"].get(m["n"])
        if not pr:
            return 404, {"message": "Not Found"}
        repo["branches"][pr["base"]["ref"]].update(repo["branches"][pr["head"]["ref"]])
        pr.update(state="closed", merged=True)
        return 200, {"merged": True, "message": "Pull Request successfully merged"}


def make_server(port: int, token: str | None = None, seed: dict | None = None) -> ThreadingHTTPServer:
    gh = FakeGitHub(token, seed)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n)
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = {}
            status, obj = gh.handle(self.command, self.path, body if isinstance(body, dict) else {},
                                    self.headers.get("Authorization", ""))
            out = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_GET = do_PUT = do_POST = do_PATCH = do_DELETE = _do

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.github = gh
    return server


if __name__ == "__main__":
    srv = make_server(int(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else None)
    print(f"fake GitHub on http://127.0.0.1:{srv.server_port}", file=sys.stderr, flush=True)
    srv.serve_forever()
