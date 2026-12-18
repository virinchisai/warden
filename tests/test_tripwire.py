"""Tripwire rules, branch patterns, the fix preset, and compatibility with older slips."""

import json
from pathlib import Path

import pytest

from warden import signer
from warden.proxy import Enforcer
from warden.slips import PRESETS, Key, Rule, Slip, build_scope, issue_slip, new_key, store, verify_slip

NOW = 1_800_000_000
FIX = build_scope(["acme/api"], "fix")


@pytest.mark.parametrize("branch,allowed", [("warden/fix-sha1", True), ("warden/a/b", True),
                                            ("main", False), ("feature", False), ("Warden/x", False), (None, False)])
def test_fix_preset_writes_only_warden_branches(branch, allowed):
    d = FIX.check("acme/api", "contents:write", {"branch": branch, "path": "src/app.py"})
    assert d.allowed is allowed
    assert d.tripwire is (not allowed)


def test_fix_preset_merge_and_approve_trip():
    assert FIX.check("acme/api", "pulls:merge", {"base": "dev"}).tripwire
    assert FIX.check("acme/api", "pulls:review", {"event": "APPROVE"}).tripwire
    assert FIX.check("acme/api", "pulls:create", {"base": "main", "head": "warden/fix"}).allowed


def test_plain_deny_does_not_trip():
    d = FIX.check("acme/api", "issues:write")
    assert not d.allowed and not d.tripwire and d.rule == "default-deny"


def test_glob_and_negation():
    r = Rule("contents:write", {"branch": "release/*"})
    assert r.matches("contents:write", {"branch": "release/1.2"})
    assert not r.matches("contents:write", {"branch": "main"})
    assert Rule("x", {"b": "!dev*"}).matches("x", {"b": "main"})
    assert not Rule("x", {"b": "!dev*"}).matches("x", {"b": "develop"})
    assert Rule("x", {"b": "!dev*"}).matches("x", {})  # unknown -> deny (fail closed)


def test_build_scope_merges_and_rejects_unknown_preset():
    s = build_scope(["acme/api"], "read", ["pulls:create"], [Rule("pulls:create", {"base": "main"})])
    assert "pulls:create" in s.allow and "contents:read" in s.allow and len(s.deny) == 1
    with pytest.raises(ValueError):
        build_scope(["acme/api"], "nope")
    assert set(PRESETS) >= {"fix", "read"}


def test_tripwire_round_trips_and_is_signed():
    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, NOW)
    slip = issue_slip("claude-code", key, priv, FIX, 600, NOW)
    again = Slip.from_dict(json.loads(json.dumps(slip.to_dict())))
    assert again == slip and any(r.tripwire for r in again.scope.deny)
    assert verify_slip(again, {key.kid: key}, NOW).allowed
    # Dropping the tripwire flag breaks the signature.
    d = slip.to_dict()
    for r in d["scope"]["deny"]:
        r.pop("tripwire", None)
    assert not verify_slip(Slip.from_dict(d), {key.kid: key}, NOW).allowed


def test_slip_signed_before_tripwires_still_verifies():
    data = json.loads((Path(__file__).parent / "fixtures" / "legacy_slip_v1.json").read_text())
    key, slip = Key.from_dict(data["key"]), Slip.from_dict(data["slip"])
    assert verify_slip(slip, {key.kid: key}, NOW + 10).allowed
    assert slip.to_dict() == data["slip"]


def test_bad_tripwire_type_rejected():
    with pytest.raises(ValueError):
        Rule.from_dict({"action": "x", "when": {}, "tripwire": "yes"})


def test_enforcer_revokes_on_tripwire(tmp_path):
    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, NOW)
    store.save_key(tmp_path / "keys", key, priv)
    slip = issue_slip("claude-code", key, priv, FIX, 600, NOW)
    enforcer = Enforcer(tmp_path / "keys", tmp_path / "rev.jsonl", lambda r, n: "main", clock=lambda: NOW + 5, approvers=frozenset({"alice@example.com"}))
    tok = slip.to_token()

    assert enforcer.decide("POST", "/repos/acme/api/pulls", tok, "claude-code", b'{"base":"main","head":"warden/fix"}').decision.allowed
    o = enforcer.decide("PUT", "/repos/acme/api/pulls/1/merge", tok, "claude-code", b"{}")
    assert not o.decision.allowed and o.decision.tripwire and "Tripwire" in o.decision.reason
    assert slip.slip_id in store.load_revoked(tmp_path / "rev.jsonl")

    after = enforcer.decide("GET", "/repos/acme/api/pulls", tok, "claude-code", b"")
    assert not after.decision.allowed and "revoked" in after.decision.reason


def test_cli_issue_with_preset_and_tripwire(tmp_path, capsys):
    from test_cli import issue, new_key as cli_new_key, run, write_config  # noqa: F401

    cfg = write_config(tmp_path)
    cli_new_key(capsys, cfg)
    code, out, err = run(capsys, "--config", cfg, "slip", "issue", "--issuer", "alice@example.com", "--agent", "a",
                         "--repo", "acme/api", "--preset", "fix", "--tripwire", "issues:write")
    assert code == 0, err
    slip = Slip.from_token(out.strip())
    assert "contents:write" in slip.scope.allow
    assert any(r.action == "issues:write" and r.tripwire for r in slip.scope.deny)
    code, _, err = run(capsys, "--config", cfg, "slip", "issue", "--issuer", "alice@example.com", "--agent", "a",
                       "--repo", "acme/api")
    assert code != 0 and "allows nothing" in err


def test_tripwire_cuts_off_every_slip_the_agent_holds(tmp_path):
    """Revoking only the tripped slip would let an agent with a second slip carry on."""
    key, priv = new_key("alice@example.com", signer.DEFAULT_ALG, NOW)
    store.save_key(tmp_path / "keys", key, priv)
    first = issue_slip("claude-code", key, priv, FIX, 600, NOW)
    second = issue_slip("claude-code", key, priv, FIX, 600, NOW + 1)
    other_agent = issue_slip("codex", key, priv, FIX, 600, NOW + 1)
    clock = [NOW + 5]
    enforcer = Enforcer(tmp_path / "keys", tmp_path / "rev.jsonl", lambda r, n: "main", clock=lambda: clock[0], approvers=frozenset({"alice@example.com"}))

    def get(slip, agent="claude-code"):
        return enforcer.decide("GET", "/repos/acme/api/pulls", slip.to_token(), agent, b"").decision

    assert get(second).allowed
    trip = enforcer.decide("PUT", "/repos/acme/api/pulls/1/merge", first.to_token(), "claude-code", b"{}").decision
    assert trip.tripwire
    assert not get(first).allowed
    d = get(second)
    assert not d.allowed and "tripwire" in d.reason.lower(), d.reason
    assert get(other_agent, "codex").allowed  # other agents are not affected

    clock[0] = NOW + 100  # a human approves a fresh slip after the trip
    fresh = issue_slip("claude-code", key, priv, FIX, 600, NOW + 50)
    assert get(fresh).allowed


def test_revocation_file_without_agent_field_still_loads(tmp_path):
    path = tmp_path / "rev.jsonl"
    path.write_text('{"slip_id": "s1", "revoked_by": "a", "reason": "", "ts": 1}\n')
    from warden.slips import integrity

    with pytest.raises(ValueError, match="integrity"):
        store.load_revoked(path)
    # The legacy record layout remains readable inside an authenticated snapshot.
    integrity.write(path, path.read_bytes())
    revoked = store.load_revoked(path)
    assert "s1" in revoked and revoked.agents == {}
