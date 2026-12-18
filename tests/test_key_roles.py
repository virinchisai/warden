import json

import pytest

from warden import config, signer
from warden.cli import main
from warden.proxy import Enforcer
from warden.slips import build_scope, issue_slip, new_key, store, verify_slip


@pytest.mark.parametrize("owner", ["warden-proxy", "audit-service", "unlisted"])
def test_only_listed_humans_can_approve_even_with_a_valid_signature(tmp_path, owner):
    keys = tmp_path / "keys"
    key, priv = new_key(owner, signer.DEFAULT_ALG, 100)
    store.save_key(keys, key, priv)
    slip = issue_slip("bot", key, priv, build_scope(["acme/api"], "read"), 30, 100)
    if owner == "warden-proxy":
        assert not verify_slip(slip, {key.kid: key}, 105).allowed
    for allowed in [frozenset({"alice"}), frozenset()]:
        proxy = Enforcer(keys, tmp_path / "rev.jsonl", lambda *_: None, clock=lambda: 105,
                         receipt_signer="audit-service", approvers=allowed)
        outcome = proxy.decide("GET", "/repos/acme/api", slip.to_token(), "bot", b"")
        assert not outcome.decision.allowed and "approv" in outcome.decision.reason


@pytest.mark.parametrize("names", ['["audit"]', '["warden-proxy"]', '["*"]', '"alice"', '[true]'])
def test_invalid_approvers_fail_at_load(tmp_path, names):
    cfg = tmp_path / "warden.toml"
    cfg.write_text(f'[receipts]\\nsigner="audit"\\n[slips]\\napprovers={names}\\n')
    with pytest.raises(ValueError):
        config.load(str(cfg))


def test_key_directory_membership_alone_never_confers_approval(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("WARDEN_CONFIG", raising=False)
    assert main(["key", "new", "--owner", "alice"]) == 0
    assert main(["slip", "issue", "--issuer", "alice", "--agent", "bot", "--repo", "a/b", "--preset", "read"]) == 2
    pub = next((tmp_path / "keys").glob("*.pub.json"))
    data = json.loads(pub.read_text())
    pub.write_text(json.dumps(dict(data, kid="bogus")))
    with pytest.raises(ValueError, match="inconsistent"):
        store.load_keyring(tmp_path / "keys")
