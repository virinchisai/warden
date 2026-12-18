"""Trust an independently retained checkpoint, never a key or head supplied by the bundle alone."""

import json
import os
from pathlib import Path

from warden import signer
from warden.slips import Key, store

from .log import LogCheck, verify_entries


def _create(path: Path, data: dict):
    # Checkpoints and their evidence are immutable snapshots. Never overwrite a previous one.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, sort_keys=True, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    store.sync_dir(path.parent)


def publish(bundle: dict, out: Path, checkpoint: Path, owner: str):
    log = bundle["log"]
    if not log["verified"] or not log["count"] or bundle["filter"]["slip_id"] is not None:
        raise ValueError("a checkpoint requires a verified, non-empty, unfiltered log")
    if out.resolve() == checkpoint.resolve() or checkpoint.exists():
        raise ValueError("choose a distinct, new checkpoint path")
    snapshot = {"format": "warden-checkpoint/1", "signer": owner, "count": log["count"], "head": log["head"],
                "bundle_digest": signer.digest(signer.canonical(bundle))}
    _create(out, bundle)
    _create(checkpoint, snapshot)


def read_checkpoint(path: Path) -> dict:
    data = json.loads(path.read_text())
    if not (isinstance(data, dict) and data.get("format") == "warden-checkpoint/1"
            and type(data.get("count")) is int and data["count"] > 0
            and all(isinstance(data.get(k), str) and data[k] for k in ("head", "signer", "bundle_digest"))):
        raise ValueError("invalid Warden checkpoint")
    return data


def anchor_for(path: Path | None, owner: str) -> tuple[int, str] | None:
    if path is None:
        return None
    data = read_checkpoint(path)
    if data["signer"] != owner:
        raise ValueError("checkpoint belongs to another receipt signer")
    return data["count"], data["head"]


def verify_bundle(path: Path, checkpoint: Path) -> LogCheck:
    trusted = read_checkpoint(checkpoint)
    bundle = json.loads(path.read_text())
    if not isinstance(bundle, dict) or bundle.get("format") != "warden-evidence/1":
        raise ValueError("invalid evidence bundle")
    # The separately distributed digest pins every field, including the public key set.
    if signer.digest(signer.canonical(bundle)) != trusted["bundle_digest"]:
        raise ValueError("evidence differs from the trusted checkpoint")
    try:
        keys = [Key.from_dict(k) for k in bundle["public_keys"]]
        if not isinstance(bundle["receipts"], list) or not all(isinstance(r, dict) for r in bundle["receipts"]):
            raise ValueError("invalid receipt list")
        if bundle["filter"]["slip_id"] is not None:
            raise ValueError("filtered exports cannot prove a complete chain")
        expected = (trusted["count"], trusted["head"])
        check = verify_entries(bundle["receipts"], {k.kid: k for k in keys}, trusted["signer"], anchor=expected)
        if (check.count, check.head) != expected or (bundle["log"]["count"], bundle["log"]["head"]) != expected:
            raise ValueError(check.error or "evidence count or head differs from trusted checkpoint")
        return check
    except (TypeError, KeyError) as e:
        raise ValueError("invalid evidence structure") from e
