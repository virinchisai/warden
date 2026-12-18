"""Named scopes for common agent jobs, so approvers review a known shape."""

from .models import Rule, Scope

PRESETS: dict[str, dict] = {
    # A security agent fixing code: read, push to warden/* branches, open a PR. Never merge.
    "fix": {
        "allow": ("metadata:read", "contents:read", "contents:objects", "contents:write", "pulls:read", "pulls:create"),
        "deny": (
            Rule("contents:write", {"branch": "!warden/*"}, tripwire=True),
            Rule("pulls:merge", tripwire=True),
            Rule("pulls:review", {"event": "APPROVE"}, tripwire=True),
        ),
    },
    # Read-only triage: look, never change.
    "read": {
        "allow": ("metadata:read", "contents:read", "pulls:read", "issues:read"),
        "deny": (),
    },
}


def build_scope(repos, preset: str | None = None, allow=(), deny=()) -> Scope:
    """Preset (if any) plus extra allow actions and deny rules. Extra rules only narrow or add."""
    base = PRESETS.get(preset) if preset else {"allow": (), "deny": ()}
    if base is None:
        raise ValueError(f"unknown preset {preset!r}; known: {', '.join(sorted(PRESETS))}")
    merged_allow = tuple(dict.fromkeys([*base["allow"], *allow]))
    return Scope(tuple(repos), merged_allow, (*base["deny"], *deny))
