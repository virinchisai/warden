"""One decision per request: slip valid? agent matches? route known? scope allows?"""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from warden.slips import Decision, Slip, store, verify_slip

from . import routes


@dataclass(frozen=True)
class Outcome:
    decision: Decision
    method: str
    path: str
    agent_id: str  # as claimed by the request header
    slip: Slip | None = None
    action: str = ""  # "" when the route is unknown
    repo: str = ""
    context: dict = field(default_factory=dict)

    def to_record(self) -> dict:
        """Flat, explainable record of the decision (input to audit receipts)."""
        return {
            "decision": "allow" if self.decision.allowed else "deny",
            "rule": self.decision.rule,
            "reason": self.decision.reason,
            "slip_id": self.slip.slip_id if self.slip else "",
            "issuer": self.slip.issuer if self.slip else "",
            "agent_id": self.agent_id,
            "method": self.method,
            "path": self.path,
            "action": self.action,
            "repo": self.repo,
            "context": self.context,
        }


class Enforcer:
    def __init__(
        self,
        keys_dir: Path,
        revocations: Path,
        lookup_pr_base: Callable[[str, int], str | None],
        clock: Callable[[], float] = time.time,
    ):
        self.keys_dir = keys_dir
        self.revocations = revocations
        self.lookup_pr_base = lookup_pr_base
        self.clock = clock

    def decide(self, method: str, path: str, slip_token: str | None, agent_id: str | None, body: bytes) -> Outcome:
        agent_id = agent_id or ""

        def out(allowed, rule, reason, **kw):
            return Outcome(Decision(allowed, rule, reason), method, path, agent_id, **kw)

        if not slip_token:
            return out(False, "no-slip", "request has no X-Warden-Slip header")
        try:
            slip = Slip.from_token(slip_token)
        except ValueError as e:
            return out(False, "malformed-slip", str(e))

        # shortcut: re-reads keys and revocations per request so revocation is immediate; cache when load matters.
        verdict = verify_slip(slip, store.load_keyring(self.keys_dir), int(self.clock()), store.load_revoked(self.revocations))
        if not verdict.allowed:
            return Outcome(verdict, method, path, agent_id, slip)
        if agent_id != slip.agent_id:
            return out(False, "agent-mismatch", f"slip is for agent {slip.agent_id!r}, request claims {agent_id!r}", slip=slip)

        route = routes.match(method, path, _json_object(body))
        if route is None:
            return out(False, "unknown-route", f"{method} {path} is not a known GitHub API route; denied by default", slip=slip)

        context = dict(route.context)
        if route.action == "pulls:merge" and slip.scope.covers_repo(route.repo):
            context["base"] = self._pr_base(route.repo, route.pr_number)
        decision = slip.scope.check(route.repo, route.action, context)
        if decision.tripwire:
            decision = self._trip(slip, decision)
        return Outcome(decision, method, path, agent_id, slip, route.action, route.repo, context)

    def _trip(self, slip: Slip, decision: Decision) -> Decision:
        """Revoke the slip and every other slip this agent holds: it tried a high-risk action."""
        try:
            store.revoke(self.revocations, slip.slip_id, "warden-tripwire", decision.rule, int(self.clock()), slip.agent_id)
        except OSError as e:  # still denied; say the revocation did not stick
            return Decision(False, decision.rule, f"{decision.reason} Revocation FAILED: {e}", True)
        return decision

    def _pr_base(self, repo: str, number: int) -> str | None:
        try:
            return self.lookup_pr_base(repo, number)
        except Exception:  # any lookup failure means "unknown", which deny rules treat as a match
            return None


def _json_object(body: bytes) -> dict:
    try:
        data = json.loads(body) if body else {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}
