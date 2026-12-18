"""Agent-facing endpoints the proxy serves under /_warden/, authenticated by agent token.

The agent side then needs only the proxy's address and its token: no slip files,
no keys. The proxy picks the agent's active slip for each GitHub call.
"""

import json
import os
import re
import time
from collections.abc import Callable
from pathlib import Path

from warden.receipts import verify_log
from warden.receipts.checkpoint import anchor_for
from warden.slips import agents, integrity, requests, store

PREFIX = "/_warden/"
_REQ = re.compile(r"/_warden/requests/([0-9a-f]{32})")


class AgentAPI:
    def __init__(self, data_dir: Path, keys_dir: Path, receipts_path: Path, receipt_signer: str,
                 clock: Callable[[], float] = time.time, *, checkpoint: Path | None = None, detached: bool = False):
        self.detached = detached
        self.checkpoint = checkpoint
        self.data_dir, self.keys_dir = Path(data_dir), Path(keys_dir)
        self.receipts_path, self.receipt_signer, self.clock = Path(receipts_path), receipt_signer, clock

    def agent_for(self, authorization: str | None) -> tuple[str | None, str]:
        token = (authorization or "").removeprefix("Bearer ").strip()
        return agents.authenticate(self.data_dir, token)

    def slip_token_for(self, agent_id: str) -> str | None:
        slip = requests.active_slip(self.data_dir, agent_id, int(self.clock()))
        return slip.to_token() if slip else None

    def handle(self, method: str, path: str, agent_id: str, body: bytes) -> tuple[int, dict]:
        now = int(self.clock())
        path = path.split("?", 1)[0]
        if method == "GET" and path == "/_warden/health":
            # Called only after bearer authentication. Do not contact GitHub or reveal local paths.
            try:
                store.load_revoked(self.data_dir / "revocations.jsonl")
                if all(os.access(p, os.W_OK) for p in
                       (self.data_dir, self.receipts_path, integrity.directory(self.data_dir))):
                    return 200, {"status": "ready"}
            except (OSError, ValueError):
                pass
            return 503, {"status": "unavailable"}
        try:
            if method == "POST" and path == "/_warden/requests":
                data = json.loads(body or b"{}")
                if not isinstance(data, dict):
                    raise ValueError("body must be a JSON object")
                req = requests.create_request(
                    self.data_dir / "requests", agent_id, data.get("repos"), data.get("preset", "fix") or None,
                    data.get("allow") or [], [], data.get("ttl_seconds", 900), str(data.get("reason", "")), now)
                command = (f"warden slip export-request {req['request_id']} --out request.json" if self.detached
                           else f"warden slip approve {req['request_id']} --issuer <their-email>")
                return 201, {"request_id": req["request_id"], "status": "pending", "next": f"Ask a human to run {command}"}
            m = _REQ.fullmatch(path)
            if method == "GET" and m:
                req = requests.load_request(self.data_dir / "requests", m[1])
                if req["agent_id"] != agent_id:
                    return 404, {"error": "no such request"}
                out = {"request_id": m[1], "status": req["status"]}
                if req["status"] == "approved":
                    slip_path = self.data_dir / "slips" / f"{req['slip_id']}.json"
                    from warden.slips import Slip

                    out.update(requests.describe_slip(self.data_dir, Slip.from_dict(json.loads(slip_path.read_text())), now))
                return 200, out
            if method == "GET" and path == "/_warden/slip":
                slip = requests.active_slip(self.data_dir, agent_id, now)
                return 200, (requests.describe_slip(self.data_dir, slip, now) if slip
                             else {"status": "none", "next": "call request_slip"})
            if method == "GET" and path == "/_warden/receipts/verify":
                check = verify_log(self.receipts_path, store.load_keyring(self.keys_dir), self.receipt_signer,
                                   anchor=anchor_for(self.checkpoint, self.receipt_signer))
                return 200, {"ok": check.ok, "count": check.count, "head": check.head, "error": check.error}
        except (ValueError, KeyError, TypeError) as e:
            return 400, {"error": str(e)}
        return 404, {"error": f"unknown Warden endpoint {method} {path}"}
