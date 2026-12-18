"""Optional organization policy. A grant limits signed slips and never authorizes a call by itself."""

import re
from dataclasses import dataclass

from warden.slips import Scope


@dataclass(frozen=True)
class Policy:
    # Exact (repository, issuer, action) triples avoid combining unrelated grants.
    grants: frozenset[tuple[str, str, str]] | None = None

    # None in development. Production starts read-only until each repository's CI is reviewed.
    ci_reviewed: frozenset[str] | None = None

    def permits(self, repo: str, issuer: str, action: str) -> bool:
        if self.ci_reviewed is not None and not action.endswith(":read") and repo.lower() not in self.ci_reviewed:
            return False
        return self.grants is None or (repo.lower(), issuer, action) in self.grants

    def check_scope(self, scope: Scope, issuer: str):
        for repo in scope.repos:
            for action in scope.allow:
                if not self.permits(repo, issuer, action):
                    raise ValueError(f"organization policy forbids {issuer!r} granting {action} on {repo!r}")

    @classmethod
    def parse(cls, policy, known_actions):
        if not isinstance(policy, dict) or set(policy) != {"grants"} or not isinstance(policy["grants"], list):
            raise ValueError("policy must contain only [[policy.grants]] entries or grants = [] to deny all")
        triples = set()
        for grant in policy["grants"]:
            if not isinstance(grant, dict) or set(grant) != {"repositories", "approvers", "actions"}:
                raise ValueError("policy grant requires exactly repositories, approvers and actions")
            for name, values in grant.items():
                if not isinstance(values, list) or not values or not all(
                    isinstance(v, str) and v.strip() and v == v.strip() and "*" not in v for v in values
                ):
                    raise ValueError(f"policy {name} must list exact non-empty names")
            unknown = set(grant["actions"]) - set(known_actions)
            if unknown:
                raise ValueError(f"unknown policy actions: {sorted(unknown)}")
            for repo in grant["repositories"]:
                if not re.fullmatch("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or set(repo.split("/")) & {".", ".."}:
                    raise ValueError(f"invalid policy repository {repo!r}")
                triples.update((repo.lower(), issuer, action)
                               for issuer in grant["approvers"] for action in grant["actions"])
        return cls(frozenset(triples))
