"""Scope matching tests: deny by default, deny overrides allow, every decision explained."""

from warden.slips import Rule, Scope

SCOPE = Scope(
    repos=("acme/api", "tools/*"),
    allow=("contents:read", "pulls:create", "pulls:merge"),
    deny=(Rule("pulls:merge", {"base": "main"}),),
)


def test_allowed_action_in_exact_repo():
    d = SCOPE.check("acme/api", "pulls:create")
    assert d.allowed
    assert d.rule == "allow:pulls:create"


def test_repo_match_is_case_insensitive():
    assert SCOPE.check("ACME/Api", "contents:read").allowed


def test_owner_wildcard():
    assert SCOPE.check("tools/linter", "contents:read").allowed


def test_owner_wildcard_does_not_leak():
    assert not SCOPE.check("toolsx/linter", "contents:read").allowed
    assert not SCOPE.check("other/tools", "contents:read").allowed
    assert not SCOPE.check("tools/a/b", "contents:read").allowed
    assert not SCOPE.check("tools/", "contents:read").allowed


def test_repo_out_of_scope_denied_even_if_action_allowed():
    d = SCOPE.check("acme/web", "contents:read")
    assert not d.allowed
    assert d.rule == "repo-not-in-scope"
    assert "acme/web" in d.reason


def test_malformed_repo_denied():
    for repo in ("", "acme", "/api", "acme/api/x"):
        assert not SCOPE.check(repo, "contents:read").allowed


def test_action_not_listed_is_default_deny():
    d = SCOPE.check("acme/api", "issues:write")
    assert not d.allowed
    assert d.rule == "default-deny"


def test_actions_match_exactly():
    assert not SCOPE.check("acme/api", "pulls:create:extra").allowed
    assert not SCOPE.check("acme/api", "pulls").allowed


def test_deny_overrides_allow():
    d = SCOPE.check("acme/api", "pulls:merge", {"base": "main"})
    assert not d.allowed
    assert d.rule == "deny[0]:pulls:merge base=main"


def test_deny_constraint_not_matching_falls_through_to_allow():
    assert SCOPE.check("acme/api", "pulls:merge", {"base": "feature-x"}).allowed


def test_deny_fails_closed_when_context_unknown():
    # Proxy could not find the PR's base branch: treat it as the denied value.
    assert not SCOPE.check("acme/api", "pulls:merge").allowed
    d = SCOPE.check("acme/api", "pulls:merge", {"base": None})
    assert not d.allowed and "base unknown" in d.reason


def test_unconditional_deny_rule():
    scope = Scope(repos=("acme/api",), allow=("pulls:merge",), deny=(Rule("pulls:merge"),))
    d = scope.check("acme/api", "pulls:merge", {"base": "dev"})
    assert not d.allowed and d.rule == "deny[0]:pulls:merge"


def test_empty_scope_denies_everything():
    assert not Scope(repos=(), allow=()).check("acme/api", "contents:read").allowed
