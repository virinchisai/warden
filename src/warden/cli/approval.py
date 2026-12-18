"""Review and sign on an approver workstation. Import only a verified response."""

import json
import os
import time
from dataclasses import replace
from pathlib import Path

from warden import signer
from warden.proxy.routes import ACTIONS
from warden.signer import ssh
from warden.slips import Key, Slip, agents, requests, store, verify_slip


def _write_new(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    store.sync_dir(path.parent)


def _read(path):
    with path.open("rb") as f:
        data = f.read(65537)
    if len(data) > 65536:
        raise ValueError("oversized approval file")
    try:
        result = json.loads(data)
    except RecursionError:
        raise ValueError("invalid approval file") from None
    if not isinstance(result, dict):
        raise ValueError("approval must be an object")
    return result


def enroll(cfg, args):
    cfg.check_approver(args.owner)
    public = ssh.public_key(args.public_key.read_bytes(), hardware=cfg.approval_mode == "security-key")
    key = Key(signer.key_id(ssh.ALG, public), ssh.ALG, signer.b64e(public), args.owner, int(time.time()))
    cfg.keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_new(cfg.keys_dir / f"{key.kid}.pub.json", key.to_dict(), 0o644)
    print(f"Enrolled approval key {key.kid}")
    return 0


def export(cfg, args):
    req = requests.load_request(cfg.requests_dir, args.request_id)
    if req.get("status") != "pending" or req.get("request_id") != args.request_id:
        raise ValueError("request is no longer pending")
    requests.request_scope(req)
    _write_new(args.out, req)
    return 0


def _id(req):
    # Bind the signed slip to the entire review, including reason and random request ID.
    return signer.digest(signer.canonical(req)).partition(":")[2]


def sign(cfg, args):
    req = _read(args.request)
    scope = requests.request_scope(req)
    if req.get("status") != "pending" or not scope.allow or set(scope.allow) - set(ACTIONS):
        raise ValueError("expected a pending request with known actions")
    cfg.check_approver(args.issuer)
    cfg.policy.check_scope(scope, args.issuer)
    public = ssh.public_key(Path(str(args.ssh_key) + ".pub").read_bytes(), hardware=cfg.approval_mode == "security-key")
    kid = signer.key_id(ssh.ALG, public)
    review = {"request_id": req["request_id"], "agent_id": req["agent_id"], "reason": req.get("reason", ""),
              "issuer": args.issuer, "key": kid, "ttl_seconds": req["ttl_seconds"], "scope": scope.to_dict()}
    print(json.dumps(review, indent=2, ensure_ascii=True))
    if input("Approve this exact request? [y/N] ").strip().lower() != "y":
        return 1
    now = int(time.time())
    slip = Slip(_id(req), req["agent_id"], args.issuer, scope, now, now + req["ttl_seconds"], ssh.ALG, kid)
    message = signer.canonical({**slip.payload(), "alg": slip.alg, "kid": kid})
    signature = ssh.sign(args.ssh_key, message)
    if not ssh.verify(public, message, signature):
        raise ValueError("approval signature did not verify")
    result = replace(slip, sig=signer.b64e(signature))
    _write_new(args.out, {"request_id": req["request_id"], "slip": result.to_dict()})
    return 0


def activate(cfg, req, slip, now):
    if agents.is_disabled(cfg.data_dir, slip.agent_id):
        raise ValueError("agent is disabled")
    for old in requests.active_slips(cfg.data_dir, slip.agent_id, now):
        store.revoke(cfg.revocations, old.slip_id, slip.issuer, f"superseded by {slip.slip_id}", now)
    store.save_slip(cfg.slips_dir, slip)
    requests.decide_request(cfg.requests_dir, req["request_id"], "approved", slip.issuer, now, slip.slip_id)


def accept(cfg, args):
    response = _read(args.approval)
    rid = response.get("request_id")
    if not isinstance(rid, str):
        raise ValueError("missing request ID")
    slip = Slip.from_dict(response.get("slip"))
    req = requests.load_request(cfg.requests_dir, rid)
    scope = requests.request_scope(req)
    if (req.get("status") != "pending" or req.get("request_id") != rid or _id(req) != slip.slip_id
            or slip.agent_id != req["agent_id"] or slip.scope != scope or slip.alg != ssh.ALG
            or slip.expires_at - slip.issued_at != req["ttl_seconds"]):
        raise ValueError("approval does not match the pending request")
    cfg.check_approver(slip.issuer)
    cfg.policy.check_scope(scope, slip.issuer)
    with store.locked(cfg.data_dir / f".approve-{slip.agent_id}.lock"):
        now = int(time.time())
        if requests.load_request(cfg.requests_dir, rid) != req:
            raise ValueError("request was changed or already decided")
        verdict = verify_slip(slip, store.load_keyring(cfg.keys_dir), now, store.load_revoked(cfg.revocations),
                              receipt_signer=cfg.receipt_signer, approvers=cfg.approvers, approval_mode=cfg.approval_mode)
        if not verdict.allowed:
            raise ValueError(verdict.reason)
        activate(cfg, req, slip, now)
    print(f"Activated signed slip {slip.slip_id}")
    return 0


def commands(key, slip):
    enroll_cmd = key.add_parser("enroll", help="trust an approver's OpenSSH public key")
    enroll_cmd.add_argument("--owner", required=True)
    enroll_cmd.add_argument("--public-key", type=Path, required=True)
    enroll_cmd.set_defaults(fn=enroll)
    out = slip.add_parser("export-request", help="export one pending request for detached approval")
    out.add_argument("request_id")
    out.add_argument("--out", type=Path, required=True)
    out.set_defaults(fn=export)
    review = slip.add_parser("sign", help="review and sign on a separate workstation")
    review.add_argument("request", type=Path)
    review.add_argument("--issuer", required=True)
    review.add_argument("--ssh-key", type=Path, required=True)
    review.add_argument("--out", type=Path, required=True)
    review.set_defaults(fn=sign)
    submit = slip.add_parser("import", help="verify and activate a detached approval")
    submit.add_argument("approval", type=Path)
    submit.set_defaults(fn=accept)
