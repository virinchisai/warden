"""CLI tests: keys, issue, inspect, revoke, and algorithm rotation by config."""

import json
import os
import stat
from pathlib import Path

import pytest

from warden import signer
from warden.cli import main
from warden.slips import Slip

from fakes import FakeSigner


def write_config(tmp_path, algorithm=None, name="warden.toml"):
    alg = algorithm or signer.DEFAULT_ALG
    cfg = tmp_path / name
    cfg.write_text(
        f'[signing]\nalgorithm = "{alg}"\n\n'
        f'[paths]\nkeys_dir = "{tmp_path / "keys"}"\ndata_dir = "{tmp_path / "data"}"\n\n'
        '[slips]\napprovers = ["alice@example.com", "alice"]\ndefault_ttl_seconds = 600\n'
    )
    return str(cfg)


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def cfg(tmp_path):
    return write_config(tmp_path)


def new_key(capsys, cfg, owner="alice@example.com"):
    code, out, err = run(capsys, "--config", cfg, "key", "new", "--owner", owner)
    assert code == 0, err
    return out.split()[0]


def issue(capsys, cfg, *extra):
    code, out, err = run(
        capsys, "--config", cfg, "slip", "issue",
        "--issuer", "alice@example.com", "--agent", "claude-code",
        "--repo", "acme/api", "--allow", "contents:read", "--allow", "pulls:create",
        "--deny", "pulls:merge base=main", *extra,
    )
    assert code == 0, err
    return out.strip()


def test_key_new_writes_private_key_owner_only(capsys, cfg, tmp_path):
    kid = new_key(capsys, cfg)
    priv = tmp_path / "keys" / f"{kid}.key"
    assert priv.exists() and (tmp_path / "keys" / f"{kid}.pub.json").exists()
    assert stat.S_IMODE(os.stat(priv).st_mode) == 0o600


def test_key_list_shows_key(capsys, cfg):
    kid = new_key(capsys, cfg)
    code, out, _ = run(capsys, "--config", cfg, "key", "list")
    assert code == 0 and kid in out and "alice@example.com" in out


def test_issue_then_inspect_valid(capsys, cfg, tmp_path):
    new_key(capsys, cfg)
    token = issue(capsys, cfg)
    slip = Slip.from_token(token)
    assert slip.scope.repos == ("acme/api",)
    assert slip.scope.deny[0].when == {"base": "main"}
    assert slip.expires_at - slip.issued_at == 600  # default from config
    saved = tmp_path / "data" / "slips" / f"{slip.slip_id}.json"
    assert stat.S_IMODE(os.stat(saved).st_mode) == 0o600

    code, out, _ = run(capsys, "--config", cfg, "slip", "inspect", token)
    assert code == 0
    assert "VALID" in out and "pulls:merge base=main" in out and slip.slip_id in out


def test_inspect_saved_file_and_json(capsys, cfg, tmp_path):
    new_key(capsys, cfg)
    slip = Slip.from_token(issue(capsys, cfg, "--ttl", "60"))
    path = tmp_path / "data" / "slips" / f"{slip.slip_id}.json"
    code, out, _ = run(capsys, "--config", cfg, "slip", "inspect", str(path), "--json")
    data = json.loads(out)
    assert code == 0 and data["decision"]["allowed"] and data["slip"]["slip_id"] == slip.slip_id


def test_issue_without_key_fails(capsys, cfg):
    code, _, err = run(capsys, "--config", cfg, "slip", "issue", "--issuer", "nobody@example.com",
                       "--agent", "a", "--repo", "acme/api", "--allow", "contents:read")
    assert code != 0 and "no signing key" in err


def test_issue_rejects_bad_ttl(capsys, cfg):
    new_key(capsys, cfg)
    code, _, err = run(capsys, "--config", cfg, "slip", "issue", "--issuer", "alice@example.com",
                       "--agent", "a", "--repo", "acme/api", "--allow", "contents:read", "--ttl", "999999")
    assert code != 0 and "ttl" in err


def test_issue_rejects_bad_deny_rule(capsys, cfg):
    new_key(capsys, cfg)
    code, _, err = run(capsys, "--config", cfg, "slip", "issue", "--issuer", "alice@example.com",
                       "--agent", "a", "--repo", "acme/api", "--allow", "contents:read", "--deny", "pulls:merge base")
    assert code != 0 and "deny" in err


def test_issue_rejects_unknown_action(capsys, cfg):
    new_key(capsys, cfg)
    code, _, err = run(capsys, "--config", cfg, "slip", "issue", "--issuer", "alice@example.com",
                       "--agent", "a", "--repo", "acme/api", "--allow", "pulls:craete")
    assert code != 0 and "pulls:craete" in err


def test_revoke_then_inspect_invalid(capsys, cfg):
    new_key(capsys, cfg)
    token = issue(capsys, cfg)
    slip_id = Slip.from_token(token).slip_id
    code, _, err = run(capsys, "--config", cfg, "slip", "revoke", slip_id, "--by", "alice@example.com", "--reason", "done")
    assert code == 0, err
    code, out, _ = run(capsys, "--config", cfg, "slip", "inspect", token)
    assert code == 1 and "INVALID" in out and "revoked" in out


def test_inspect_garbage_token(capsys, cfg):
    code, _, err = run(capsys, "--config", cfg, "slip", "inspect", "not-a-token")
    assert code != 0 and "error" in err


def test_unknown_algorithm_in_config_fails(capsys, tmp_path):
    cfg = write_config(tmp_path, algorithm="no-such-alg")
    code, _, err = run(capsys, "--config", cfg, "key", "list")
    assert code != 0 and "no-such-alg" in err


def test_missing_explicit_config_fails(capsys, tmp_path):
    code, _, err = run(capsys, "--config", str(tmp_path / "nope.toml"), "key", "list")
    assert code != 0 and "nope.toml" in err


def test_rotation_by_config_old_and_new_slips_coexist(capsys, tmp_path, monkeypatch):
    monkeypatch.setitem(signer._SIGNERS, FakeSigner.alg_id, FakeSigner())
    old_cfg = write_config(tmp_path)
    new_key(capsys, old_cfg)
    old_token = issue(capsys, old_cfg)

    # Rotate: same keys/data dirs, only the algorithm setting changes.
    new_cfg = write_config(tmp_path, algorithm=FakeSigner.alg_id, name="rotated.toml")
    new_key(capsys, new_cfg)
    new_token = issue(capsys, new_cfg)

    assert Slip.from_token(old_token).alg == signer.DEFAULT_ALG
    assert Slip.from_token(new_token).alg == FakeSigner.alg_id
    for token in (old_token, new_token):
        code, out, _ = run(capsys, "--config", new_cfg, "slip", "inspect", token)
        assert code == 0 and "VALID" in out


def test_receipts_list_and_verify(capsys, cfg, tmp_path):
    from warden.receipts import ReceiptLog
    from warden.slips import store

    code, out, err = run(capsys, "--config", cfg, "key", "new", "--owner", "warden-proxy")
    assert code == 0, err
    key = store.find_signing_key(tmp_path / "keys", "warden-proxy", signer.DEFAULT_ALG)
    log = ReceiptLog(tmp_path / "data" / "receipts.jsonl", key,
                     store.load_private_key(tmp_path / "keys", key.kid), signer.DEFAULT_DIGEST)
    base = {"rule": "r", "reason": "why", "issuer": "alice@example.com", "agent_id": "claude-code",
            "method": "PUT", "path": "/repos/acme/api/pulls/1/merge", "action": "pulls:merge",
            "repo": "acme/api", "context": {}}
    log.append({**base, "decision": "allow", "slip_id": "s1"})
    log.append({**base, "decision": "deny", "slip_id": "s2"})
    log.close()

    code, out, _ = run(capsys, "--config", cfg, "receipts", "list", "--decision", "deny")
    assert code == 0 and "s2" in out and "s1" not in out

    code, out, _ = run(capsys, "--config", cfg, "receipts", "list", "--slip", "s1", "--json")
    rows = [json.loads(x) for x in out.splitlines()]
    assert len(rows) == 1 and rows[0]["seq"] == 0

    code, out, _ = run(capsys, "--config", cfg, "receipts", "verify")
    assert code == 0 and "OK" in out and "2 receipts" in out

    path = tmp_path / "data" / "receipts.jsonl"
    path.write_text(path.read_text().replace('"deny"', '"allow"'))
    code, out, _ = run(capsys, "--config", cfg, "receipts", "verify")
    assert code == 1 and "FAIL" in out


def test_receipts_list_escapes_terminal_control_chars(capsys, cfg, tmp_path):
    from warden.receipts import ReceiptLog
    from warden.slips import store

    run(capsys, "--config", cfg, "key", "new", "--owner", "warden-proxy")
    key = store.find_signing_key(tmp_path / "keys", "warden-proxy", signer.DEFAULT_ALG)
    log = ReceiptLog(tmp_path / "data" / "receipts.jsonl", key,
                     store.load_private_key(tmp_path / "keys", key.kid), signer.DEFAULT_DIGEST)
    log.append({"decision": "deny", "rule": "no-slip", "reason": "r", "slip_id": "", "issuer": "",
                "agent_id": "evil\x1b[2J\u202e", "method": "GET", "path": "/x", "action": "", "repo": "", "context": {}})
    log.close()
    code, out, _ = run(capsys, "--config", cfg, "receipts", "list")
    assert code == 0 and "\x1b" not in out and "\u202e" not in out
    assert "evil\\x1b[2J\\u202e" in out


def test_github_app_config_needs_all_fields(capsys, tmp_path):
    cfg = write_config(tmp_path)
    Path(cfg).write_text(Path(cfg).read_text() + '\n[proxy.github_app]\napp_id = "1"\n')
    code, _, err = run(capsys, "--config", cfg, "key", "list")
    assert code != 0 and "installation_id" in err


def test_github_app_config_loads(tmp_path):
    from warden import config as config_mod

    cfg = write_config(tmp_path)
    Path(cfg).write_text(Path(cfg).read_text() +
                         '\n[proxy.github_app]\napp_id = 12\ninstallation_id = "34"\nprivate_key = "keys/app.pem"\n')
    c = config_mod.load(cfg)
    assert (c.github_app_id, c.github_installation_id, c.github_app_key) == ("12", "34", Path("keys/app.pem"))
