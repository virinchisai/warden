"""Agent slip requests and human approval."""

import pytest

from warden.slips import Slip, requests, store

from test_cli import new_key as cli_new_key
from test_cli import run, write_config

NOW = 1_800_000_000


def make(tmp_path, **kw):
    args = dict(agent_id="claude-code", repos=["acme/api"], preset="fix", allow=[], deny=[], ttl_seconds=900,
                reason="replace SHA-1", now=NOW)
    args.update(kw)
    return requests.create_request(tmp_path / "data" / "requests", **args)


def test_create_list_and_decide(tmp_path):
    rdir = tmp_path / "data" / "requests"
    req = make(tmp_path)
    assert req["status"] == "pending" and len(req["request_id"]) == 32
    assert [r["request_id"] for r in requests.list_requests(rdir, "pending")] == [req["request_id"]]
    requests.decide_request(rdir, req["request_id"], "denied", "alice@example.com", NOW)
    assert requests.list_requests(rdir, "pending") == []
    with pytest.raises(ValueError, match="already denied"):
        requests.decide_request(rdir, req["request_id"], "approved", "alice@example.com", NOW)


@pytest.mark.parametrize("bad", [{"repos": []}, {"ttl_seconds": 0}, {"ttl_seconds": 10**7}, {"preset": "root"},
                                 {"deny": [{"action": "x", "when": {"b": 1}}]}, {"repos": "acme/api"},
                                 {"repos": ["acme/../victim"]}, {"repos": ["acme"]}, {"repos": ["../x"]},
                                 {"allow": "contents:write"}, {"allow": [1]}, {"allow": ["pulls:create\x1b[2J"]},
                                 {"allow": ["no-colon"]}])
def test_create_rejects_bad_requests(tmp_path, bad):
    with pytest.raises(ValueError):
        make(tmp_path, **bad)


@pytest.mark.parametrize("rid", ["../../keys/x", "", "ABC", "0" * 31])
def test_request_ids_cannot_escape_dir(tmp_path, rid):
    with pytest.raises(ValueError):
        requests.load_request(tmp_path, rid)


def test_cli_approve_issues_slip_for_requesting_agent(tmp_path, capsys):
    cfg = write_config(tmp_path)
    cli_new_key(capsys, cfg)
    req = make(tmp_path, reason="fix \x1b[31mred\x1b[0m")

    code, out, _ = run(capsys, "--config", cfg, "slip", "requests")
    assert code == 0 and req["request_id"] in out and "\x1b" not in out

    code, out, err = run(capsys, "--config", cfg, "slip", "approve", req["request_id"], "--issuer", "alice@example.com", "--yes")
    assert code == 0, err
    assert "\x1b" not in out and "[tripwire]" in out
    done = requests.load_request(tmp_path / "data" / "requests", req["request_id"])
    assert done["status"] == "approved" and done["decided_by"] == "alice@example.com"
    slip = Slip.from_dict(__import__("json").loads((tmp_path / "data" / "slips" / f"{done['slip_id']}.json").read_text()))
    assert slip.agent_id == "claude-code" and slip.issuer == "alice@example.com"
    assert "contents:write" in slip.scope.allow

    code, _, err = run(capsys, "--config", cfg, "slip", "approve", req["request_id"], "--issuer", "alice@example.com", "--yes")
    assert code != 0 and "already approved" in err


def test_cli_approve_needs_confirmation(tmp_path, capsys, monkeypatch):
    cfg = write_config(tmp_path)
    cli_new_key(capsys, cfg)
    req = make(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    code, out, _ = run(capsys, "--config", cfg, "slip", "approve", req["request_id"], "--issuer", "alice@example.com")
    assert code == 1 and "not approved" in out
    assert requests.load_request(tmp_path / "data" / "requests", req["request_id"])["status"] == "pending"
    assert not list((tmp_path / "data").glob("slips/*.json"))


def test_cli_approve_rejects_unknown_actions_from_agent(tmp_path, capsys):
    cfg = write_config(tmp_path)
    cli_new_key(capsys, cfg)
    req = make(tmp_path, preset=None, allow=["admin:everything"])
    code, _, err = run(capsys, "--config", cfg, "slip", "approve", req["request_id"], "--issuer", "alice@example.com", "--yes")
    assert code != 0 and "admin:everything" in err


def test_cli_deny(tmp_path, capsys):
    cfg = write_config(tmp_path)
    req = make(tmp_path)
    code, out, _ = run(capsys, "--config", cfg, "slip", "deny", req["request_id"], "--by", "alice@example.com")
    assert code == 0 and requests.load_request(tmp_path / "data" / "requests", req["request_id"])["status"] == "denied"
    assert store.load_revoked(tmp_path / "data" / "revocations.jsonl") == set()


def test_pending_requests_capped_per_agent(tmp_path):
    for _ in range(requests.MAX_PENDING_PER_AGENT):
        make(tmp_path)
    with pytest.raises(ValueError, match="pending"):
        make(tmp_path)
    make(tmp_path, agent_id="codex")  # other agents are unaffected


def test_new_approval_supersedes_older_slip(tmp_path, capsys):
    cfg = write_config(tmp_path)
    cli_new_key(capsys, cfg)
    first = make(tmp_path, preset=None, allow=["pulls:create", "pulls:merge"])
    second = make(tmp_path, preset="read")  # same second: ordering alone cannot pick the right slip
    for req in (first, second):
        assert run(capsys, "--config", cfg, "slip", "approve", req["request_id"], "--issuer", "alice@example.com", "--yes")[0] == 0
    import time
    active = requests.active_slips(tmp_path / "data", "claude-code", int(time.time()))
    done = requests.load_request(tmp_path / "data" / "requests", second["request_id"])
    assert [s.slip_id for s in active] == [done["slip_id"]]
    assert "pulls:merge" not in active[0].scope.allow


def test_cli_errors_escape_agent_text(tmp_path, capsys):
    import json as _json
    cfg = write_config(tmp_path)
    cli_new_key(capsys, cfg)
    req = make(tmp_path, preset="read")
    path = tmp_path / "data" / "requests" / f"{req['request_id']}.json"
    data = _json.loads(path.read_text())
    data["allow"] = ["evil:\x1b[2Jx"]  # written straight to the file, bypassing create_request
    path.write_text(_json.dumps(data))
    code, _, err = run(capsys, "--config", cfg, "slip", "approve", req["request_id"], "--issuer", "alice@example.com", "--yes")
    assert code != 0 and "\x1b" not in err and "evil:" in err
