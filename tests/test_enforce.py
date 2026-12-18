"""Enforcer: every request gets one explainable decision."""

import json

import pytest

from warden import signer
from warden.proxy import Enforcer
from warden.slips import Rule, Scope, issue_slip, new_key, store

NOW = 1_800_000_000
SCOPE = Scope(
    repos=("acme/api",),
    allow=("contents:read", "pulls:create", "pulls:merge"),
    deny=(Rule("pulls:merge", {"base": "main"}),),
)
PR_BASES = {1: "main", 2: "feature-x"}


@pytest.fixture
def env(tmp_path):
    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, NOW)
    store.save_key(tmp_path / "keys", key, priv)
    slip = issue_slip("claude-code", key, priv, SCOPE, 3600, NOW)
    lookups = []

    def lookup(repo, number):
        lookups.append((repo, number))
        return PR_BASES.get(number)

    enforcer = Enforcer(tmp_path / "keys", tmp_path / "revocations.jsonl", lookup, clock=lambda: NOW + 5, approvers=frozenset({"alice@example.com"}))
    return enforcer, slip, lookups, tmp_path


def decide(enforcer, slip, method, path, body=b"", agent="claude-code", token=None):
    return enforcer.decide(method, path, token if token is not None else slip.to_token(), agent, body)


def test_open_pr_allowed(env):
    enforcer, slip, _, _ = env
    o = decide(enforcer, slip, "POST", "/repos/acme/api/pulls", json.dumps({"base": "main", "head": "fix"}).encode())
    assert o.decision.allowed and o.decision.rule == "allow:pulls:create"
    assert o.action == "pulls:create" and o.repo == "acme/api" and o.slip.slip_id == slip.slip_id


def test_merge_to_main_denied_using_upstream_base(env):
    enforcer, slip, lookups, _ = env
    o = decide(enforcer, slip, "PUT", "/repos/acme/api/pulls/1/merge")
    assert not o.decision.allowed and o.decision.rule.startswith("deny[0]")
    assert o.context == {"base": "main"} and lookups == [("acme/api", 1)]


def test_merge_to_feature_allowed(env):
    enforcer, slip, _, _ = env
    assert decide(enforcer, slip, "PUT", "/repos/acme/api/pulls/2/merge").decision.allowed


def test_merge_with_unknown_base_fails_closed(env):
    enforcer, slip, _, _ = env
    o = decide(enforcer, slip, "PUT", "/repos/acme/api/pulls/99/merge")
    assert not o.decision.allowed and o.context == {"base": None}


def test_merge_base_lookup_error_fails_closed(env):
    _, slip, _, tmp = env

    def boom(repo, n):
        raise OSError("upstream down")

    enforcer = Enforcer(tmp / "keys", tmp / "revocations.jsonl", boom, clock=lambda: NOW, approvers=frozenset({"alice@example.com"}))
    assert not decide(enforcer, slip, "PUT", "/repos/acme/api/pulls/2/merge").decision.allowed


def test_no_lookup_for_out_of_scope_repo(env):
    enforcer, slip, lookups, _ = env
    o = decide(enforcer, slip, "PUT", "/repos/other/repo/pulls/2/merge")
    assert o.decision.rule == "repo-not-in-scope" and lookups == []


def test_missing_slip(env):
    enforcer, slip, _, _ = env
    o = decide(enforcer, slip, "GET", "/repos/acme/api/contents/x", token="")
    assert not o.decision.allowed and o.decision.rule == "no-slip" and o.slip is None


def test_malformed_slip(env):
    enforcer, slip, _, _ = env
    o = decide(enforcer, slip, "GET", "/repos/acme/api/contents/x", token="garbage")
    assert o.decision.rule == "malformed-slip"


def test_agent_mismatch(env):
    enforcer, slip, _, _ = env
    o = decide(enforcer, slip, "GET", "/repos/acme/api/contents/x", agent="codex")
    assert not o.decision.allowed and o.decision.rule == "agent-mismatch"


def test_unknown_route_default_deny(env):
    enforcer, slip, _, _ = env
    o = decide(enforcer, slip, "DELETE", "/repos/acme/api")
    assert not o.decision.allowed and o.decision.rule == "unknown-route" and o.action == ""


def test_revocation_takes_effect_immediately(env):
    enforcer, slip, _, tmp = env
    assert decide(enforcer, slip, "GET", "/repos/acme/api/contents/x").decision.allowed
    store.revoke(tmp / "revocations.jsonl", slip.slip_id, "alice@example.com", "", NOW)
    o = decide(enforcer, slip, "GET", "/repos/acme/api/contents/x")
    assert not o.decision.allowed and "revoked" in o.decision.reason


def test_expired_slip(env):
    _, slip, _, tmp = env
    enforcer = Enforcer(tmp / "keys", tmp / "revocations.jsonl", lambda r, n: None, clock=lambda: NOW + 7200, approvers=frozenset({"alice@example.com"}))
    assert "expired" in decide(enforcer, slip, "GET", "/repos/acme/api/contents/x").decision.reason


def test_non_json_body_rejected(env):
    enforcer, slip, _, _ = env
    o = decide(enforcer, slip, "POST", "/repos/acme/api/pulls", b"not json")
    assert o.decision.rule == "bad-request" and not o.decision.allowed


def test_outcome_log_record_is_explainable(env):
    enforcer, slip, _, _ = env
    rec = decide(enforcer, slip, "PUT", "/repos/acme/api/pulls/1/merge").to_record()
    assert rec["decision"] == "deny" and rec["slip_id"] == slip.slip_id
    assert rec["issuer"] == "alice@example.com" and rec["rule"] and rec["reason"]
    assert rec["method"] == "PUT" and rec["action"] == "pulls:merge"
