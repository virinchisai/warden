"""Receipt data model."""

from dataclasses import asdict, dataclass, field, fields

_SEAL = ("hash", "alg", "kid", "sig")


@dataclass(frozen=True)
class Receipt:
    seq: int  # 0-based position in the log
    ts: int  # unix seconds
    decision: str  # "allow" | "deny" | "result" (linked to an allow by context.decision_hash)
    rule: str  # Decision.rule that decided
    reason: str
    slip_id: str  # "" when no valid slip was presented
    issuer: str  # approving human from the slip
    agent_id: str  # as claimed by the request
    method: str
    path: str
    action: str  # "" when the route is unknown
    repo: str
    context: dict = field(default_factory=dict)
    prev_hash: str = ""  # hash of the previous receipt; "" for seq 0
    hash: str = ""  # "<digest-alg>:<hex>" of the canonical payload
    alg: str = ""
    kid: str = ""
    sig: str = ""

    def payload(self) -> dict:
        """Content covered by `hash`. The signature covers payload + hash + alg + kid."""
        return {k: v for k, v in asdict(self).items() if k not in _SEAL}

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Receipt":
        if not isinstance(d, dict):
            raise ValueError("receipt must be an object")
        names = {f.name for f in fields(cls)}
        if set(d) != names:
            raise ValueError(f"receipt fields differ: missing {sorted(names - set(d))}, extra {sorted(set(d) - names)}")
        for f in fields(cls):
            want = {"int": int, "str": str, "dict": dict}[f.type if isinstance(f.type, str) else f.type.__name__]
            if not isinstance(d[f.name], want) or isinstance(d[f.name], bool):
                raise ValueError(f"receipt field {f.name!r} must be {want.__name__}")
        return cls(**d)
