"""File storage for keys, issued slips and the revocation list.

Layout:
  <keys_dir>/<kid>.pub.json   public Key record
  <keys_dir>/<kid>.key        base64 private key, mode 0600
  <slips_dir>/<slip_id>.json  issued slip
  <revocations>               JSON lines, append-only
"""

import fcntl
import json
import os
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path

from warden import signer

from . import integrity
from .models import Key, Slip


def _write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    sync_dir(path.parent)


def save_key(keys_dir: Path, key: Key, private_key: bytes) -> None:
    keys_dir = Path(keys_dir)
    keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _write_private(keys_dir / f"{key.kid}.key", signer.b64e(private_key))
    (keys_dir / f"{key.kid}.pub.json").write_text(json.dumps(key.to_dict(), indent=2) + "\n")


def load_keyring(keys_dir: Path) -> dict[str, Key]:
    files = sorted(Path(keys_dir).glob("*.pub.json"))
    return dict(_keyring(tuple((p, integrity.fingerprint(p)) for p in files)))


@lru_cache(maxsize=8)
def _keyring(versions):
    keys = (Key.from_dict(json.loads(p.read_text())) for p, _ in versions)
    ring = {}
    for key in keys:
        if key.kid in ring or signer.key_id(key.alg, signer.b64d(key.public_key)) != key.kid:
            raise ValueError("duplicate or inconsistent key identity")
        ring[key.kid] = key
    if any(integrity.fingerprint(p) != version for p, version in versions):
        raise ValueError("keyring changed while reading")
    return ring


def load_private_key(keys_dir: Path, kid: str) -> bytes:
    return signer.b64d((Path(keys_dir) / f"{kid}.key").read_text().strip())


def find_signing_key(keys_dir: Path, owner: str, alg: str) -> Key | None:
    """Newest key of `owner` for `alg`: after rotation, new slips use the new scheme."""
    mine = [k for k in load_keyring(keys_dir).values() if k.owner == owner and k.alg == alg]
    return max(mine, key=lambda k: k.created_at, default=None)


def save_slip(slips_dir: Path, slip: Slip) -> Path:
    slips_dir = Path(slips_dir)
    # Owner-only: keep signed authorization records private.
    slips_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = slips_dir / f"{slip.slip_id}.json"
    _write_private(path, json.dumps(slip.to_dict(), indent=2) + "\n")
    return path


def sync_dir(path: Path) -> None:
    """Persist a file creation, rename or removal along with its contents."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _mark_initialized(lock: Path) -> None:
    # Creating a lock file precedes acquiring the flock. Only content written
    # while holding it establishes that a revocation log must exist.
    if not lock.stat().st_size:
        with lock.open("a") as marker:
            marker.write("initialized\n")
            marker.flush()
            os.fsync(marker.fileno())
        sync_dir(lock.parent)


def revoke(path: Path, slip_id: str, by: str, reason: str, now: int, agent_id: str = "") -> None:
    """Revoke one slip. With agent_id (tripwires), also revoke every slip that agent got at or before `now`."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"slip_id": slip_id, "revoked_by": by, "reason": reason, "ts": now}
    if agent_id:
        entry["agent_id"] = agent_id
    lock = path.with_suffix(".lock")
    with locked(lock):
        previous = integrity.read(path)
        if lock.stat().st_size and not previous:
            raise ValueError("revocation log missing or empty after initialization")
        _mark_initialized(lock)
        integrity.write(path, (previous or b"") + json.dumps(entry).encode() + b"\n")


class Revoked(set):
    """Revoked slip IDs, plus per-agent cutoffs: slips an agent got at or before a tripwire are revoked."""

    def __init__(self, ids=(), agents=None):
        super().__init__(ids)
        self.agents: dict[str, int] = dict(agents or {})

    def covers(self, slip) -> bool:
        cutoff = max(self.agents.get(slip.agent_id, -1), self.agents.get("*", -1))
        return slip.slip_id in self or slip.issued_at <= cutoff


def load_revoked(path: Path) -> Revoked:
    """Revoked slips. A corrupt file raises (fail closed), never yields a partial set."""
    path = Path(path)
    lock = path.with_suffix(".lock")
    if not lock.exists() and integrity.read(path) is None:
        return Revoked()
    with locked(lock):
        content = integrity.read(path)
        if not content:
            raise ValueError("revocation log missing or empty after initialization")
        _mark_initialized(lock)
    result = _parse_revoked(path, content)
    return Revoked(result, result.agents)


@lru_cache(maxsize=4)
def _parse_revoked(path, content):
    lines = content.decode().splitlines()
    revoked = Revoked()
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            if not isinstance(entry["slip_id"], str) or not entry["slip_id"]:
                raise ValueError("invalid slip ID")
            revoked.add(entry["slip_id"])
            if "agent_id" in entry:
                agent, ts = entry["agent_id"], entry["ts"]
                if not isinstance(agent, str) or not agent or type(ts) is not int or ts < 0:
                    raise ValueError("invalid agent cutoff")
                revoked.agents[agent] = max(ts, revoked.agents.get(agent, ts))
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"{path}:{n}: corrupt revocation entry") from None
    return revoked


@contextmanager
def locked(path: Path):
    """Exclusive inter-process lock on `path` (a lock file), for read-modify-write of shared state."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
