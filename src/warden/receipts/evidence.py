"""Evidence bundle for auditors and compliance reports.

One JSON file: the receipt log's verification result, who approved what
(requests and slips, without the signatures that make slips usable), the
receipts themselves, the public keys to check them, and how this evidence maps
to common controls. The control mapping is a starting point for an auditor,
not a certification.
"""

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from warden.slips import Slip, requests, store

from .log import verify_entries
from .model import Receipt

CONTROLS = [
    {"framework": "SOC 2", "control": "CC6.1 Logical access",
     "evidence": "Every agent call to GitHub was checked against a slip naming the agent, repos and actions; see receipts."},
    {"framework": "SOC 2", "control": "CC6.3 Least privilege and removal of access",
     "evidence": "Slips are short-lived and task-scoped; revocations, tripwires and agent disablement are listed."},
    {"framework": "SOC 2", "control": "CC7.2 Monitoring of system components",
     "evidence": "Allowed and blocked actions are both recorded, each with the rule and reason."},
    {"framework": "EU AI Act", "control": "Art. 12 Record-keeping",
     "evidence": "Signed, hash-chained receipts record each action of the AI agent automatically."},
    {"framework": "EU AI Act", "control": "Art. 14 Human oversight",
     "evidence": "A named human approved each slip with their own signing key; see approvals."},
]

LIMITS = [
    "Tail removal is detectable only through a trusted checkpoint kept separately. "
    "Approvals and summaries are export metadata. Only the receipts carry proxy signatures.",
    "Receipts cover only calls that went through Warden. Run `warden doctor` in the agent's environment to "
    "check it had no other route to GitHub.",
]


def build_bundle(data_dir: Path, keys_dir: Path, receipts_path: Path, receipt_signer: str,
                 slip_id: str | None = None, now: int | None = None, *, anchor=None) -> dict:
    data_dir = Path(data_dir)
    keyring = store.load_keyring(keys_dir)
    lines = receipts_path.read_text().splitlines() if receipts_path.exists() else []
    check = verify_entries(lines, keyring, receipt_signer, anchor=anchor)
    try:
        all_receipts = [Receipt.from_dict(json.loads(line)) for line in lines]
    except (ValueError, TypeError):  # unreadable line: verification already reports where
        all_receipts = []
    receipts = [r for r in all_receipts if slip_id in (None, r.slip_id)]

    slips = {}
    for p in sorted((data_dir / "slips").glob("*.json")) if (data_dir / "slips").exists() else []:
        s = Slip.from_dict(json.loads(p.read_text()))
        if slip_id in (None, s.slip_id):
            slips[s.slip_id] = {"slip_id": s.slip_id, "agent_id": s.agent_id, "approved_by": s.issuer,
                                "issued_at": s.issued_at, "expires_at": s.expires_at, "alg": s.alg, "kid": s.kid,
                                "scope": s.scope.to_dict()}  # no signature: the bundle must not carry usable slips
    approvals = [{k: r.get(k) for k in ("request_id", "agent_id", "reason", "status", "decided_by", "decided_at", "slip_id")}
                 for r in requests.list_requests(data_dir / "requests") if slip_id in (None, r.get("slip_id"))]
    kids = {r.kid for r in receipts} | {s["kid"] for s in slips.values()}
    denied = [r for r in receipts if r.decision == "deny"]
    allowed = {r.hash for r in receipts if r.decision == "allow"}
    results = [r for r in receipts if r.decision == "result"]
    linked = {r.context.get("decision_hash") for r in results}
    revoked = store.load_revoked(data_dir / "revocations.jsonl")
    return {
        "format": "warden-evidence/1",
        "generated_at": datetime.fromtimestamp(now, UTC).isoformat() if now else datetime.now(UTC).isoformat(),
        "filter": {"slip_id": slip_id},
        "log": {"verified": check.ok, "count": check.count, "head": check.head, "error": check.error},
        "summary": {
            "receipts": len(receipts), "allowed": len(allowed), "denied": len(denied),
            "upstream": dict(Counter(r.context.get("state", "unknown") for r in results)),
            "without_result": len(allowed - linked),
            "tripwires": sum("Tripwire" in r.reason for r in denied),
            "agents": sorted({r.agent_id for r in receipts if r.agent_id}),
            "approvers": sorted({s["approved_by"] for s in slips.values()}),
            "agents_cut_off": sorted(set(revoked.agents) - {"*"}),
            "recovery_cutoff": revoked.agents.get("*"),
        },
        "approvals": approvals,
        "slips": list(slips.values()),
        "receipts": [r.to_dict() for r in receipts],
        "public_keys": [keyring[k].to_dict() for k in sorted(kids) if k in keyring],
        "controls": CONTROLS,
        "limits": LIMITS,
    }
