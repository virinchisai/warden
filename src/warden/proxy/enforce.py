"""One decision per request: slip valid? agent matches? route known? scope allows?"""

import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from warden.policy import Policy
from warden.slips import Decision, Slip, build_scope, agents, integrity, store, verify_slip

from warden.slips.presets import PATH_GUARDS

from . import routes


@dataclass(frozen=True)
class Outcome:
    decision: Decision
    method: str
    path: str
    agent_id: str  # authenticated by the proxy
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
        *,
        policy: Policy = Policy(),
        receipt_signer: str = "warden-proxy",
        approval_mode: str = "local",
        approvers: frozenset[str] | None = None,
        lookup_source: Callable[[str], str | None] | None = None,
    ):
        self.policy = policy
        self.receipt_signer = receipt_signer
        self.approval_mode = approval_mode
        self.approvers = approvers if approvers is not None else frozenset(
            issuer for _, issuer, _ in policy.grants or ())
        self.lookup_source = lookup_source
        self.keys_dir = keys_dir
        self.revocations = revocations
        self.lookup_pr_base = lookup_pr_base
        self.clock = clock
        self.halted = threading.Event()
        self.marker = integrity.directory(revocations.parent) / revocations.with_suffix(".running").name
        self.armed = False

    def start(self):
        """Arm recovery while the proxy holds the exclusive receipt writer lock."""
        self.revocations.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        integrity.prepare(self.revocations.parent)
        store.load_revoked(self.revocations)
        agents.load_agents(self.revocations.parent)
        if self.marker.exists():
            # An interrupted write may have left no record of which agent tripped.
            store.revoke(self.revocations, "recovery", "warden-proxy", "unclean shutdown", int(self.clock()), "*")
        with self.marker.open("w") as marker:
            marker.write("proxy active\n")
            marker.flush()
            os.fsync(marker.fileno())
        store.sync_dir(self.marker.parent)
        self.armed = True

    def close(self):
        if self.armed and not self.halted.is_set():
            self.marker.unlink()
            self.armed = False
            store.sync_dir(self.marker.parent)

    def decide(self, method: str, path: str, slip_token: str | None, agent_id: str | None, body: bytes) -> Outcome:
        agent_id = agent_id or ""

        def out(allowed, rule, reason, **kw):
            return Outcome(Decision(allowed, rule, reason), method, path, agent_id, **kw)

        if self.halted.is_set():
            return out(False, "storage-failure", "proxy halted until storage is repaired and proxy restarted")
        if not slip_token:
            return out(False, "no-slip", "agent has no active slip")
        try:
            slip = Slip.from_token(slip_token)
        except ValueError as e:
            return out(False, "malformed-slip", str(e))

        try:
            if agents.is_disabled(self.revocations.parent, slip.agent_id):
                return out(False, "agent-disabled", "agent disabled", slip=slip)
            revoked = store.load_revoked(self.revocations)
            keys = store.load_keyring(self.keys_dir)
        except (OSError, ValueError):
            return out(False, "storage-failure", "cannot verify agent or revocation state", slip=slip)
        verdict = verify_slip(slip, keys, int(self.clock()), revoked, receipt_signer=self.receipt_signer,
                              approvers=self.approvers, approval_mode=self.approval_mode)
        if not verdict.allowed:
            return Outcome(verdict, method, path, agent_id, slip)
        if agent_id != slip.agent_id:
            return out(False, "agent-mismatch", f"slip is for agent {slip.agent_id!r}, request claims {agent_id!r}", slip=slip)

        data = _json_object(body)
        if data is None:
            return out(False, "bad-request", "expected an unambiguous JSON object", slip=slip)
        route = routes.match(method, path, data)
        if route is None:
            return out(False, "unknown-route", f"{method} {path} is not a known GitHub API route; denied by default", slip=slip)

        context = dict(route.context)
        permitted = self.policy.permits(route.repo, slip.issuer, route.action)
        if (permitted and route.action == "pulls:merge" and slip.scope.covers_repo(route.repo)
                and route.action in slip.scope.allow
                and not any(r.action == route.action and not r.when for r in slip.scope.deny)):
            context["base"] = self._pr_base(route.repo, route.pr_number)
        decision = slip.scope.check(route.repo, route.action, context)
        if decision.allowed and self.policy.ci_reviewed is not None and not route.action.endswith(":read"):
            # Mandatory even for a hand-crafted or previously issued custom slip.
            decision = build_scope([route.repo], "fix").check(route.repo, route.action, context)
        if decision.allowed and permitted:
            for guard in PATH_GUARDS:
                if guard.matches(route.action, context):
                    decision = Decision(False, "protected-path", "Tripwire: protected or unknown path", True)
                    break
            if route.action in ("contents:branch", "contents:tag"):
                # Ref creation can publish an arbitrary pre-existing commit. Only
                # the trusted source head can seed a branch through this route.
                sha = data.get("sha")
                if (not self.lookup_source or not isinstance(sha, str) or not sha
                        or sha != self.lookup_source(route.repo)):
                    decision = Decision(False, "branch-source", "cannot confirm the trusted branch head")
        if decision.tripwire:
            decision = self._trip(slip, decision)
        elif not permitted:
            decision = Decision(False, "organization-policy",
                                f"organization policy denies {route.action} on {route.repo} for {slip.issuer!r}")
        return Outcome(decision, method, path, agent_id, slip, route.action, route.repo, context)

    def still_active(self, slip: Slip) -> bool:
        """Recheck mutable state after a slow lookup, disk sync or App token refresh."""
        return (not self.halted.is_set()
                and not agents.is_disabled(self.revocations.parent, slip.agent_id)
                and not store.load_revoked(self.revocations).covers(slip)
                and verify_slip(slip, store.load_keyring(self.keys_dir), int(self.clock()),
                                receipt_signer=self.receipt_signer, approvers=self.approvers,
                                approval_mode=self.approval_mode).allowed)

    def _trip(self, slip: Slip, decision: Decision) -> Decision:
        """Revoke the slip and every other slip this agent holds: it tried a high-risk action."""
        try:
            store.revoke(self.revocations, slip.slip_id, "warden-tripwire", decision.rule, int(self.clock()), slip.agent_id)
        except (OSError, ValueError):
            self.halted.set()
            return Decision(False, decision.rule, "Tripwire: revocation write failed. Proxy halted.", True)
        return decision

    def _pr_base(self, repo: str, number: int) -> str | None:
        try:
            return self.lookup_pr_base(repo, number)
        except Exception:  # any lookup failure means "unknown", which deny rules treat as a match
            return None


def _unique_object(pairs):
    obj = dict(pairs)
    if len({k.casefold() for k, _ in pairs}) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def _json_object(body: bytes) -> dict | None:
    if not body:
        return {}
    try:
        obj = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode()
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None
