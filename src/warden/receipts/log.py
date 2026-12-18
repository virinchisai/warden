"""Append-only receipt log (JSON lines) and its verifier.

Each receipt stores the hash of the one before it, so editing, deleting or
reordering any receipt breaks the chain. Each receipt is signed by the proxy's
key. Algorithms come from the receipt itself, so a log can span a rotation.

Limit: cutting receipts off the END leaves a valid shorter chain. Anchor the
head hash (`warden receipts verify` prints it) somewhere else to detect that.
"""

import fcntl
import json
import os
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from warden import signer
from warden.slips import Key

from .model import Receipt


@dataclass(frozen=True)
class LogCheck:
    ok: bool
    count: int  # receipts verified
    head: str  # hash of the last verified receipt ("" if none)
    error: str = ""


def read_receipts(path: Path) -> list[Receipt]:
    path = Path(path)
    if not path.exists():
        return []
    return [Receipt.from_dict(json.loads(line)) for line in path.read_text().splitlines() if line.strip()]


class ReceiptLog:
    """Single writer per file (enforced with an exclusive lock), thread-safe within it."""

    def __init__(self, path: Path, key: Key, private_key: bytes, digest_alg: str, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key, self._priv, self._digest_alg, self._clock = key, private_key, digest_alg, clock
        signer.digest(b"", digest_alg)  # unknown digest fails now, not on first request
        self._lock = threading.Lock()
        self._f = open(self.path, "a")
        try:
            fcntl.flock(self._f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._f.close()
            raise RuntimeError(f"receipt log {self.path} is in use by another process") from None
        # shortcut: reads the whole file once at start to find the tail; seek from the end if logs get large.
        try:
            receipts = read_receipts(self.path)
        except (ValueError, TypeError) as e:
            self._f.close()
            raise ValueError(f"receipt log {self.path} is corrupt; run `warden receipts verify`: {e}") from None
        self._seq = receipts[-1].seq + 1 if receipts else 0
        self._prev = receipts[-1].hash if receipts else ""

    def append(self, record: dict) -> Receipt:
        """Seal and durably write one receipt. Raises if it cannot be written."""
        with self._lock:
            r = Receipt(seq=self._seq, ts=int(self._clock()), prev_hash=self._prev, **record)
            h = signer.digest(signer.canonical(r.payload()), self._digest_alg)
            sealed = signer.sign_payload({**r.payload(), "hash": h}, self._key.alg, self._key.kid, self._priv)
            r = Receipt.from_dict(sealed)
            self._f.write(json.dumps(r.to_dict(), sort_keys=True) + "\n")
            self._f.flush()
            os.fsync(self._f.fileno())
            self._seq, self._prev = r.seq + 1, r.hash
            return r

    def close(self) -> None:
        self._f.close()  # also releases the lock


def verify_log(path: Path, keyring: dict[str, Key], signer_owner: str, *, anchor=None) -> LogCheck:
    """Check every receipt: order, chain link, hash, signing key and signature.
    Only keys owned by `signer_owner` (the proxy) may sign receipts; an approver's
    key in the same keyring must not be able to forge one."""
    path = Path(path)
    lines = path.read_text().splitlines() if path.exists() else []
    return verify_entries(lines, keyring, signer_owner, anchor=anchor)


def verify_entries(entries: Iterable[str | dict], keyring: dict[str, Key], signer_owner: str,
                   *, anchor: tuple[int, str] | None = None) -> LogCheck:
    """Verify one snapshot. A trusted checkpoint must be a prefix of this chain."""
    prev, count = "", 0
    pending = {}

    def fail(msg: str) -> LogCheck:
        return LogCheck(False, count, prev, msg)

    for n, line in enumerate(entries, 1):
        try:
            r = Receipt.from_dict(json.loads(line) if isinstance(line, str) else line)
        except (ValueError, TypeError) as e:
            return fail(f"line {n}: unreadable receipt ({e})")
        where = f"line {n}, seq {r.seq}"
        if r.seq != count:
            return fail(f"{where}: expected seq {count} (receipt missing or reordered)")
        if r.prev_hash != prev:
            return fail(f"{where}: prev_hash does not match previous receipt (chain broken)")
        digest_alg = r.hash.partition(":")[0]
        try:
            if signer.digest(signer.canonical(r.payload()), digest_alg) != r.hash:
                return fail(f"{where}: hash mismatch (receipt altered)")
            key = keyring.get(r.kid)
            if key is None:
                return fail(f"{where}: unknown key {r.kid!r}")
            if key.owner != signer_owner:
                return fail(f"{where}: key {r.kid!r} belongs to {key.owner!r}, not receipt signer {signer_owner!r}")
            if key.alg != r.alg:
                return fail(f"{where}: key algorithm {key.alg!r} does not match receipt algorithm {r.alg!r}")
            if not signer.verify_payload(r.to_dict(), signer.b64d(key.public_key)):
                return fail(f"{where}: bad signature")
        except signer.UnknownAlgorithm as e:
            return fail(f"{where}: {e}")
        except ValueError:
            return fail(f"{where}: key {r.kid!r} has a malformed public key")
        identity = (r.agent_id, r.issuer, r.slip_id, r.method, r.path, r.repo, r.action)
        if r.decision == "allow":
            pending[r.hash] = identity
        elif r.decision == "result":
            link = r.context.get("decision_hash")
            if not isinstance(link, str) or pending.pop(link, None) != identity:
                return fail(f"{where}: missing, duplicate or mismatched decision for result")
        elif r.decision != "deny":
            return fail(f"{where}: unknown receipt type")
        prev, count = r.hash, count + 1
        if anchor and count == anchor[0] and prev != anchor[1]:
            return fail(f"{where}: trusted checkpoint mismatch")
    if anchor and count < anchor[0]:
        return fail("log shorter than trusted checkpoint")
    return LogCheck(True, count, prev)
