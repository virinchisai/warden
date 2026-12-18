"""Slip requests: an agent asks, a human approves (signing with their own key) or denies.

Requests are written by agents, so everything in them is untrusted until a human
approves. Approval re-validates the scope; nothing in a request grants anything.
"""

import json
import os
import re
import uuid
from pathlib import Path

from .issue import MAX_TTL_SECONDS
from .models import Rule
from .presets import build_scope

_ID = re.compile(r"[0-9a-f]{32}")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/(\*|[A-Za-z0-9_.-]+)")
_ACTION = re.compile(r"[a-z][a-z_]{0,30}:[a-z][a-z_]{0,30}")
MAX_PENDING_PER_AGENT = 5  # a hijacked agent must not bury the real request in the approver's queue
STATUSES = ("pending", "approved", "denied")


def _path(requests_dir: Path, request_id: str) -> Path:
    if not _ID.fullmatch(request_id or ""):
        raise ValueError(f"bad request id {request_id!r}")
    return Path(requests_dir) / f"{request_id}.json"


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)  # atomic: readers never see a half-written request


def create_request(requests_dir: Path, agent_id: str, repos: list[str], preset: str | None, allow: list[str],
                   deny: list[dict], ttl_seconds: int, reason: str, now: int) -> dict:
    """Validate shape (not authority) and store a pending request."""
    if not isinstance(repos, list) or not repos or not all(isinstance(r, str) and _REPO.fullmatch(r) for r in repos):
        raise ValueError("repos must be a non-empty list of 'owner/name' (or 'owner/*')")
    if any(r.split("/")[0] in (".", "..") or r.split("/")[1] in (".", "..") for r in repos):
        raise ValueError("repos must not use '.' or '..'")
    if not isinstance(allow, list) or not all(isinstance(a, str) and _ACTION.fullmatch(a) for a in allow):
        raise ValueError("allow must be a list of action names like 'pulls:create'")
    if not isinstance(deny, list):
        raise ValueError("deny must be a list of rules")
    pending = [r for r in list_requests(requests_dir, "pending") if r.get("agent_id") == agent_id]
    if len(pending) >= MAX_PENDING_PER_AGENT:
        raise ValueError(f"agent already has {len(pending)} pending requests; wait for a human to decide")
    if not isinstance(ttl_seconds, int) or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be 1..{MAX_TTL_SECONDS}")
    rules = [Rule.from_dict(r) for r in deny]
    build_scope(repos, preset, allow, rules)  # raises on unknown preset
    req = {
        "request_id": uuid.uuid4().hex, "status": "pending", "agent_id": agent_id,
        "repos": list(repos), "preset": preset, "allow": list(allow), "deny": [r.to_dict() for r in rules],
        "ttl_seconds": ttl_seconds, "reason": str(reason)[:500], "created_at": now,
    }
    _write(_path(requests_dir, req["request_id"]), req)
    return req


def load_request(requests_dir: Path, request_id: str) -> dict:
    path = _path(requests_dir, request_id)
    if not path.exists():
        raise ValueError(f"no such request {request_id}")
    return json.loads(path.read_text())


def list_requests(requests_dir: Path, status: str | None = None) -> list[dict]:
    out = []
    for p in sorted(Path(requests_dir).glob("*.json")) if Path(requests_dir).exists() else []:
        if _ID.fullmatch(p.stem):
            r = json.loads(p.read_text())
            if status in (None, r.get("status")):
                out.append(r)
    return sorted(out, key=lambda r: r.get("created_at", 0))


def decide_request(requests_dir: Path, request_id: str, status: str, by: str, now: int, slip_id: str = "") -> dict:
    """Mark a pending request approved or denied. A decided request cannot change again."""
    if status not in ("approved", "denied"):
        raise ValueError("status must be approved or denied")
    req = load_request(requests_dir, request_id)
    if req.get("status") != "pending":
        raise ValueError(f"request {request_id} is already {req.get('status')}")
    req.update(status=status, decided_by=by, decided_at=now, slip_id=slip_id)
    _write(_path(requests_dir, request_id), req)
    return req


def request_scope(req: dict):
    return build_scope(req["repos"], req.get("preset"), req.get("allow", []), [Rule.from_dict(r) for r in req.get("deny", [])])


def active_slips(data_dir: Path, agent_id: str, now: int) -> list:
    """The agent's approved slips that are not expired or revoked, newest first."""
    from . import store
    from .models import Slip

    revoked = store.load_revoked(Path(data_dir) / "revocations.jsonl")
    out = []
    for req in reversed(list_requests(Path(data_dir) / "requests", "approved")):
        if req.get("agent_id") != agent_id:
            continue
        path = Path(data_dir) / "slips" / f"{req['slip_id']}.json"
        if not path.exists():
            continue
        slip = Slip.from_dict(json.loads(path.read_text()))
        if not revoked.covers(slip) and now < slip.expires_at:
            out.append(slip)
    return out


def active_slip(data_dir: Path, agent_id: str, now: int):
    """The agent's one active slip (approving a new one supersedes the old), else None."""
    slips = active_slips(data_dir, agent_id, now)
    return slips[0] if slips else None


def describe_slip(data_dir: Path, slip, now: int) -> dict:
    from . import store

    revoked = store.load_revoked(Path(data_dir) / "revocations.jsonl").covers(slip)
    state = "revoked" if revoked else "expired" if now >= slip.expires_at else "active"
    return {"status": "approved", "slip": state, "slip_id": slip.slip_id, "approved_by": slip.issuer,
            "expires_in_seconds": max(0, slip.expires_at - now), "repos": list(slip.scope.repos),
            "allow": list(slip.scope.allow),
            "deny": [r.describe() + (" [tripwire]" if r.tripwire else "") for r in slip.scope.deny]}
