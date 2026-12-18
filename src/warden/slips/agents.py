"""Registered agents and their tokens.

An agent holds one secret: its agent token. It never holds slips, GitHub
credentials or keys; the proxy looks up its slips. Only a digest of each token
is stored. Disabling an agent is the kill switch: its token stops working and
every slip it holds is revoked.
"""

import json
import os
import re
import secrets
import tempfile
from pathlib import Path

from warden import signer

from . import store

TOKEN_PREFIX = "wag_"
_AGENT_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _path(data_dir: Path) -> Path:
    return Path(data_dir) / "agents.json"


def load_agents(data_dir: Path) -> dict:
    path = _path(data_dir)
    return json.loads(path.read_text()) if path.exists() else {}


def _save(data_dir: Path, agents: dict) -> None:
    """Call only under _lock(data_dir)."""
    path = _path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".agents-", suffix=".tmp")  # mode 0600
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(agents, indent=2) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    store.sync_dir(path.parent)


def _lock(data_dir: Path):
    return store.locked(Path(data_dir) / ".agents.lock")


def add_agent(data_dir: Path, agent_id: str, now: int, rotate: bool = False) -> str:
    """Register an agent (or rotate its token). Returns the token; it is shown once and not stored."""
    if not _AGENT_ID.fullmatch(agent_id or ""):
        raise ValueError("agent id must be 1-64 letters, digits, '.', '_' or '-'")
    token = TOKEN_PREFIX + secrets.token_hex(32)
    with _lock(data_dir):
        agents = load_agents(data_dir)
        if agent_id in agents and not rotate:
            raise ValueError(f"agent {agent_id!r} exists; use --rotate for a new token")
        disabled = agents.get(agent_id, {}).get("disabled", False)  # rotating never re-enables a killed agent
        agents[agent_id] = {**agents.get(agent_id, {}), "token_digest": signer.digest(token.encode()),
                            "created_at": now, "disabled": disabled}
        _save(data_dir, agents)
    return token


def is_disabled(data_dir: Path, agent_id: str) -> bool:
    return load_agents(data_dir).get(agent_id, {}).get("disabled", False)


def enable_agent(data_dir: Path, agent_id: str) -> None:
    """Undo the kill switch for the token. Slips revoked by it stay revoked."""
    with _lock(data_dir):
        agents = load_agents(data_dir)
        if agent_id not in agents:
            raise ValueError(f"no such agent {agent_id!r}")
        record = agents[agent_id]
        if "disabled_at" in record:
            revoked = store.load_revoked(Path(data_dir) / "revocations.jsonl")
            if revoked.agents.get(agent_id, -1) < record["disabled_at"]:
                raise ValueError("revocation incomplete: repeat agent disable before enabling")
        record["disabled"] = False
        _save(data_dir, agents)


def authenticate(data_dir: Path, token: str) -> tuple[str | None, str]:
    """(agent_id, "") for a valid enabled token, else (None, reason)."""
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
        return None, "missing or malformed agent token"
    agents = load_agents(data_dir)
    for agent_id, rec in agents.items():
        alg = rec["token_digest"].partition(":")[0]
        if secrets.compare_digest(signer.digest(token.encode(), alg), rec["token_digest"]):
            return (None, f"agent {agent_id!r} is disabled") if rec.get("disabled") else (agent_id, "")
    return None, "unknown agent token"


def disable_agent(data_dir: Path, revocations: Path, agent_id: str, by: str, reason: str, now: int) -> None:
    """Kill switch: the token stops working and every slip the agent got so far is revoked."""
    with _lock(data_dir):
        agents = load_agents(data_dir)
        if agent_id not in agents:
            raise ValueError(f"no such agent {agent_id!r}")
        agents[agent_id]["disabled"] = True
        agents[agent_id]["disabled_at"] = now
        _save(data_dir, agents)
        store.revoke(revocations, f"agent:{agent_id}", by, reason or "agent disabled", now, agent_id)
