"""Audit receipts. M1: data model only. Chaining, signing and the log come in M4."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Receipt:
    seq: int
    ts: int  # unix seconds
    slip_id: str  # "" when no valid slip was presented
    issuer: str  # approving human from the slip
    agent_id: str
    method: str
    path: str
    action: str  # "" when the route is unknown
    decision: str  # "allow" | "deny"
    rule: str  # Decision.rule that decided
    reason: str
    prev_hash: str  # "<digest-alg>:<hex>" of previous receipt, "" for the first
    hash: str = ""
    alg: str = ""
    kid: str = ""
    sig: str = ""

    def payload(self) -> dict:
        """Content covered by hash and signature."""
        return {k: v for k, v in asdict(self).items() if k not in ("hash", "alg", "kid", "sig")}

    def to_dict(self) -> dict:
        return asdict(self)
