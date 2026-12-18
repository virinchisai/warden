import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from warden import config, signer
from warden.cli import main
from warden.proxy import Enforcer
from warden.slips import agents, build_scope, issue_slip, new_key, requests, store


@pytest.fixture
def detached(tmp_path, monkeypatch):
    key = tmp_path / "human" / "approval"
    key.parent.mkdir()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    path = tmp_path / "proxy.toml"
    path.write_text(f'[paths]\nkeys_dir="{tmp_path}/public"\ndata_dir="{tmp_path}/data"\n'
                    '[slips]\napprovers=["alice"]\napproval_mode="ssh"\n')
    cfg = config.load(str(path))
    agent = "bot"
    agents.add_agent(cfg.data_dir, agent, 0)
    req = requests.create_request(cfg.requests_dir, agent, ["acme/api"], "read", [], [], 300, "read files", 1)
    args = ["--config", str(path)]
    request, response = tmp_path / "request", tmp_path / "response"
    assert main([*args, "key", "enroll", "--owner", "alice", "--public-key", f"{key}.pub"]) == 0
    assert main([*args, "slip", "export-request", req["request_id"], "--out", str(request)]) == 0
    # Only the approver's workstation has the private key. It needs no proxy data.
    human = tmp_path / "human" / "warden.toml"
    human.write_text('[slips]\napprovers=["alice"]\napproval_mode="ssh"\n')
    monkeypatch.setattr("builtins.input", lambda _: "y")
    assert main(["--config", str(human), "slip", "sign", str(request), "--issuer", "alice",
                 "--ssh-key", str(key), "--out", str(response)]) == 0
    assert not list(cfg.keys_dir.glob("*.key"))
    return cfg, args, req, response


def test_approval_is_bound_to_request_and_consumed_once(detached):
    cfg, args, req, response = detached
    assert main([*args, "slip", "approve", req["request_id"], "--issuer", "alice", "--yes"]) == 2
    accept = [*args, "slip", "import", str(response)]
    assert main(accept) == 0 and main(accept) == 2
    active = requests.active_slip(cfg.data_dir, "bot", int(time.time()))
    for mode, allowed in [("ssh", True), ("security-key", False)]:
        enforcer = Enforcer(cfg.keys_dir, cfg.revocations, lambda *_: None, approvers=cfg.approvers, approval_mode=mode)
        assert enforcer.decide("GET", "/repos/acme/api", active.to_token(), "bot", b"").decision.allowed == allowed


@pytest.mark.parametrize("change", ["reason", "signature", "scope", "key", "disabled"])
def test_changed_request_or_revoked_authority_refused(detached, change):
    cfg, args, req, response = detached
    data = json.loads(response.read_text())
    if change == "reason":
        (cfg.requests_dir / f"{req['request_id']}.json").write_text(json.dumps(dict(req, reason="different")))
    elif change == "signature":
        data["slip"]["sig"] = signer.b64e(b"bad")
    elif change == "scope":
        data["slip"]["scope"]["allow"].append("pulls:merge")
    elif change == "key":
        next(cfg.keys_dir.glob("*.pub.json")).unlink()
    else:
        agents.disable_agent(cfg.data_dir, cfg.revocations, "bot", "admin", "stop", int(time.time()))
    response.write_text(json.dumps(data))
    assert main([*args, "slip", "import", str(response)]) == 2
    assert requests.active_slip(cfg.data_dir, "bot", int(time.time())) is None


def test_local_key_cannot_substitute_for_external_approver(tmp_path):
    key, secret = new_key("alice", signer.DEFAULT_ALG, 1)
    store.save_key(tmp_path, key, secret)
    slip = issue_slip("bot", key, secret, build_scope(["acme/api"], "read"), 60, int(time.time()))
    proxy = Enforcer(tmp_path, tmp_path / "rev.jsonl", lambda *_: None, approvers={"alice"}, approval_mode="ssh")
    result = proxy.decide("GET", "/repos/acme/api", slip.to_token(), "bot", b"")
    assert not result.decision.allowed and "detached" in result.decision.reason


def test_concurrent_pending_requests_are_bounded(tmp_path):
    def request(i):
        try:
            return requests.create_request(tmp_path, "bot", ["acme/api"], "read", [], [], 60, "read", i)
        except ValueError as exc:
            assert "pending" in str(exc)

    with ThreadPoolExecutor(8) as pool:
        assert sum(bool(r) for r in pool.map(request, range(25))) == requests.MAX_PENDING_PER_AGENT


def test_security_key_enrollment_validates_key_material():
    import base64

    from warden.signer import ssh

    name = b"sk-ssh-ed25519@openssh.com"
    incomplete = name + b" " + base64.b64encode(len(name).to_bytes(4) + name)
    with pytest.raises(ValueError, match="validate approval key"):
        ssh.public_key(incomplete, hardware=True)


def test_hardware_verifier_requires_user_verification(monkeypatch):
    from pathlib import Path

    from warden.signer import ssh

    checked = []

    def check(command, **kwargs):
        options = Path(command[command.index("-f") + 1]).read_text()
        checked.append(options)
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(ssh, "public_key", lambda key: key)
    monkeypatch.setattr(ssh.subprocess, "run", check)
    assert not ssh.verify(b"sk-ssh-ed25519@openssh.com placeholder", b"test", b"invalid")
    assert checked[0].startswith("approver verify-required ")
