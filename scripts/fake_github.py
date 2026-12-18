"""Minimal local stand-in for the GitHub REST API, for the demo. Not GitHub.

Supports: create PR, get PR, merge PR. Records every call it receives;
GET /_demo/calls returns them so the demo can prove what reached "GitHub".

Usage: python scripts/fake_github.py PORT
"""

import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PULL = re.compile(r"/repos/([^/]+/[^/]+)/pulls/(\d+)(/merge)?")


class State:
    lock = threading.Lock()
    prs: dict = {}  # (repo, number) -> pr
    calls: list = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        if not self.path.startswith("/_demo/"):
            with State.lock:
                State.calls.append({"method": self.command, "path": self.path,
                                    "authorization": self.headers.get("Authorization", "")})
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def do_GET(self):
        self._body()
        if self.path == "/_demo/calls":
            return self._reply(200, State.calls)
        m = PULL.fullmatch(self.path)
        pr = State.prs.get((m[1], int(m[2]))) if m and not m[3] else None
        self._reply(200, pr) if pr else self._reply(404, {"message": "Not Found"})

    def do_POST(self):
        body = self._body()
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)/pulls", self.path)
        if not m:
            return self._reply(404, {"message": "Not Found"})
        with State.lock:
            number = len(State.prs) + 1
            pr = {"number": number, "title": body.get("title", ""), "state": "open", "merged": False,
                  "head": {"ref": body.get("head")}, "base": {"ref": body.get("base")}}
            State.prs[(m[1], number)] = pr
        self._reply(201, pr)

    def do_PUT(self):
        self._body()
        m = PULL.fullmatch(self.path)
        pr = State.prs.get((m[1], int(m[2]))) if m and m[3] else None
        if not pr:
            return self._reply(404, {"message": "Not Found"})
        pr.update(state="closed", merged=True)
        self._reply(200, {"merged": True, "message": "Pull Request successfully merged"})


def main(port: int) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"fake GitHub on http://127.0.0.1:{server.server_port}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main(int(sys.argv[1]))
