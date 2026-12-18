from pathlib import Path

import pytest

from test_cli import write_config
from warden import config, signer
from warden.cli import main
from warden.policy import Policy
from warden.proxy import ACTIONS, Enforcer
from warden.slips import Scope, build_scope, issue_slip, new_key, requests, store

READ = {"repositories": ["Acme/API"], "approvers": ["alice"], "actions": ["contents:read"]}


@pytest.mark.parametrize("bad", [
    {}, {"grant": []}, {"grants": False}, {"grants": [dict(READ, typo=True)]},
    {"grants": [dict(READ, actions=["unknown"])]}, {"grants": [dict(READ, approvers=[])]},
    {"grants": [dict(READ, repositories=["acme/*"])]}, {"grants": [dict(READ, approvers="alice")]},
])
def test_bad_policy_fails_closed(bad):
    with pytest.raises(ValueError):
        Policy.parse(bad, ACTIONS)


def test_grants_are_scoped_and_default_deny():
    second = dict(READ, approvers=["bob"], actions=["pulls:merge"])
    policy = Policy.parse({"grants": [READ, second]}, ACTIONS)
    assert policy.permits("acme/api", "alice", "contents:read")
    assert not policy.permits("acme/other", "alice", "contents:read")
    assert not policy.permits("acme/api", "alice", "pulls:merge")
    assert not policy.permits("acme/api", "bob", "contents:read")
    assert not Policy.parse({"grants": []}, ACTIONS).permits("acme/api", "bob", "contents:read")
    with pytest.raises(ValueError):
        policy.check_scope(Scope(("acme/*",), ("contents:read",)), "alice")


def test_policy_applies_at_issue_and_approval(tmp_path, capsys):
    path = Path(write_config(tmp_path))
    with path.open("a") as f:
        f.write('\n[[policy.grants]]\nrepositories=["acme/api"]\napprovers=["alice"]\nactions=["contents:read"]\n')
    cfg = config.load(str(path))
    args = ["--config", str(path)]
    assert main([*args, "key", "new", "--owner", "alice"]) == 0
    command = [*args, "slip", "issue", "--issuer", "alice", "--agent", "bot", "--repo", "acme/api"]
    assert main([*command, "--allow", "contents:read"]) == 0
    assert main([*command, "--allow", "pulls:merge"]) == 2
    req = requests.create_request(cfg.requests_dir, "bot", ["acme/api"], "fix", [], [], 300, "fix", 100)
    assert main([*args, "slip", "approve", req["request_id"], "--issuer", "alice", "--yes"]) == 2
    assert "organization policy forbids" in capsys.readouterr().err
    assert requests.load_request(cfg.requests_dir, req["request_id"])["status"] == "pending"


def test_enforce_old_slips_before_upstream_lookup_and_preserve_tripwire(tmp_path):
    key, priv = new_key("alice", signer.DEFAULT_ALG, 100)
    store.save_key(tmp_path / "keys", key, priv)
    policy = Policy.parse({"grants": [READ]}, ACTIONS)
    enforcer = Enforcer(tmp_path / "keys", tmp_path / "revocations.jsonl",
                        lambda *_: pytest.fail("unexpected upstream call"), clock=lambda: 110, policy=policy)

    def decide(scope, method="PUT", endpoint="pulls/1/merge"):
        slip = issue_slip("bot", key, priv, scope, 60, 100)
        return enforcer.decide(method, "/repos/acme/api/" + endpoint, slip.to_token(), "bot", b"{}").decision

    broad = Scope(("acme/*",), ("pulls:merge", "contents:read"))
    assert decide(broad).rule == "organization-policy"
    assert decide(broad, "GET", "contents/app.py").allowed
    assert not decide(Scope(("acme/api",), ("pulls:read",)), "GET", "contents/app.py").allowed
    assert decide(build_scope(["acme/api"], "fix")).tripwire
