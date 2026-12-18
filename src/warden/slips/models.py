"""Data model: Key, Rule, Scope, Slip, Decision.

Algorithm fields (alg) are opaque IDs; only warden.signer knows what they mean.
"""

import base64
import binascii
import json
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase

from warden import signer


@dataclass(frozen=True)
class Decision:
    """An explainable enforcement result: which rule decided, and why."""

    allowed: bool
    rule: str
    reason: str
    tripwire: bool = False  # the deny came from a tripwire rule: the slip must be revoked


@dataclass(frozen=True)
class Key:
    kid: str
    alg: str
    public_key: str  # base64
    owner: str  # the human (or system) who holds the private key
    created_at: int

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Key":
        _require_dict(d, "key")
        return cls(
            kid=_str(d, "kid"),
            alg=_str(d, "alg"),
            public_key=_str(d, "public_key"),
            owner=_str(d, "owner"),
            created_at=_int(d, "created_at"),
        )


@dataclass(frozen=True)
class Rule:
    """A deny rule. `when` constraints must all match for the rule to apply.

    A constraint value is a glob ('warden/*'); a leading '!' negates it ('!warden/*'
    = any branch outside warden/). A tripwire rule also revokes the slip when it fires.
    """

    action: str
    when: dict[str, str] = field(default_factory=dict)
    tripwire: bool = False

    def matches(self, action: str, context: dict) -> bool:
        return action == self.action and all(_value_matches(v, context.get(k)) for k, v in self.when.items())

    def describe(self) -> str:
        return " ".join([self.action, *(f"{k}={v}" for k, v in sorted(self.when.items()))])

    def to_dict(self) -> dict:
        d = {"action": self.action, "when": dict(self.when)}
        if self.tripwire:  # omitted when false, so slips signed before tripwires still verify
            d["tripwire"] = True
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        _require_dict(d, "deny rule")
        when = d.get("when", {})
        if not isinstance(when, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in when.items()):
            raise ValueError("deny rule 'when' must map strings to strings")
        tripwire = d.get("tripwire", False)
        if not isinstance(tripwire, bool):
            raise ValueError("deny rule 'tripwire' must be a boolean")
        return cls(action=_str(d, "action"), when=dict(when), tripwire=tripwire)


def _value_matches(pattern: str, value) -> bool:
    if isinstance(value, list):
        # One denied path rejects the entire change, including for negated globs.
        return not value or any(_value_matches(pattern, item) for item in value)
    if not isinstance(value, str):  # fail closed: an unknown value counts as matching the deny rule
        return True
    if pattern.startswith("!"):
        return not fnmatchcase(value, pattern[1:])
    return fnmatchcase(value, pattern)


@dataclass(frozen=True)
class Scope:
    repos: tuple[str, ...]  # "owner/name" or "owner/*"
    allow: tuple[str, ...]  # action names, matched exactly
    deny: tuple[Rule, ...] = ()

    def check(self, repo: str, action: str, context: dict | None = None) -> Decision:
        """Deny by default. Order: repo scope, then deny rules, then allow list."""
        context = context or {}
        if not self.covers_repo(repo):
            return Decision(False, "repo-not-in-scope", f"repo {repo!r} is not in slip scope {list(self.repos)}")
        for i, rule in enumerate(self.deny):
            if rule.matches(action, context):
                rid = f"deny[{i}]:{rule.describe()}"
                unknown = sorted(k for k in rule.when if context.get(k) is None)
                note = f" ({', '.join(unknown)} unknown, treated as matching)" if unknown else ""
                trip = " Tripwire: slip revoked." if rule.tripwire else ""
                return Decision(False, rid, f"{action} on {repo} denied by rule {rule.describe()!r}{note}.{trip}", rule.tripwire)
        if action in self.allow:
            return Decision(True, f"allow:{action}", f"{action} on {repo} is allowed by slip")
        return Decision(False, "default-deny", f"{action} is not in the slip's allow list")

    def covers_repo(self, repo: str) -> bool:
        owner, _, name = repo.lower().partition("/")
        if not owner or not name or "/" in name:
            return False
        for pattern in self.repos:
            p_owner, _, p_name = pattern.lower().partition("/")
            if p_owner == owner and p_name in ("*", name):
                return True
        return False

    def to_dict(self) -> dict:
        return {"repos": list(self.repos), "allow": list(self.allow), "deny": [r.to_dict() for r in self.deny]}

    @classmethod
    def from_dict(cls, d: dict) -> "Scope":
        _require_dict(d, "scope")
        deny = d.get("deny", [])
        if not isinstance(deny, list):
            raise ValueError("scope 'deny' must be a list")
        return cls(
            repos=tuple(_str_list(d, "repos")),
            allow=tuple(_str_list(d, "allow")),
            deny=tuple(Rule.from_dict(r) for r in deny),
        )


@dataclass(frozen=True)
class Slip:
    slip_id: str
    agent_id: str
    issuer: str  # approving human; must own the signing key
    scope: Scope
    issued_at: int  # unix seconds
    expires_at: int
    alg: str = ""
    kid: str = ""
    sig: str = ""

    def payload(self) -> dict:
        """The signed content, without alg/kid/sig (the signer adds those)."""
        return {
            "slip_id": self.slip_id,
            "agent_id": self.agent_id,
            "issuer": self.issuer,
            "scope": self.scope.to_dict(),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def to_dict(self) -> dict:
        return {**self.payload(), "alg": self.alg, "kid": self.kid, "sig": self.sig}

    @classmethod
    def from_dict(cls, d: dict) -> "Slip":
        """Parse untrusted input. Raises ValueError on any malformed field."""
        _require_dict(d, "slip")
        return cls(
            slip_id=_str(d, "slip_id"),
            agent_id=_str(d, "agent_id"),
            issuer=_str(d, "issuer"),
            scope=Scope.from_dict(d.get("scope")),
            issued_at=_int(d, "issued_at"),
            expires_at=_int(d, "expires_at"),
            alg=_str(d, "alg"),
            kid=_str(d, "kid"),
            sig=_str(d, "sig"),
        )

    def to_token(self) -> str:
        """Compact form for inspection: unpadded base64url of canonical JSON."""
        return base64.urlsafe_b64encode(signer.canonical(self.to_dict())).decode().rstrip("=")

    @classmethod
    def from_token(cls, token: str) -> "Slip":
        """Parse an untrusted token. Raises ValueError on anything malformed."""
        try:
            data = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
        except (binascii.Error, ValueError) as e:
            raise ValueError(f"malformed slip token: {e}") from None
        return cls.from_dict(data)


def _require_dict(d, what: str) -> None:
    if not isinstance(d, dict):
        raise ValueError(f"{what} must be an object")


def _str(d: dict, k: str) -> str:
    v = d.get(k)
    if not isinstance(v, str):
        raise ValueError(f"field {k!r} must be a string")
    return v


def _int(d: dict, k: str) -> int:
    v = d.get(k)
    if not isinstance(v, int) or isinstance(v, bool):
        raise ValueError(f"field {k!r} must be an integer")
    return v


def _str_list(d: dict, k: str) -> list[str]:
    v = d.get(k)
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError(f"field {k!r} must be a list of strings")
    return v
