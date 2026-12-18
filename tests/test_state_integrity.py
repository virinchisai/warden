import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from warden import signer
from warden.slips import agents, integrity, new_key, store


@pytest.mark.parametrize("attack", ["edit", "rollback", "delete", "missing-tag"])
def test_agent_state_fails_closed_after_tampering(tmp_path, attack):
    data = tmp_path / "data"
    token = agents.add_agent(data, "bot", 1)
    path = data / "agents.json"
    old = path.read_bytes()
    agents.disable_agent(data, data / "revocations.jsonl", "bot", "alice", "", 2)
    assert agents.authenticate(data, token)[0] is None
    if attack == "edit":
        records = json.loads(path.read_bytes())
        records["bot"]["disabled"] = False
        path.write_text(json.dumps(records))
    elif attack == "rollback":
        path.write_bytes(old)
    elif attack == "missing-tag":
        (integrity.directory(data) / "agents.json.tag").unlink()
    else:
        path.unlink()
    with pytest.raises(ValueError):
        agents.authenticate(data, token)
    with pytest.raises(ValueError):
        agents.add_agent(data, "other", 3)


@pytest.mark.parametrize("attack", ["edit", "rollback", "delete"])
def test_even_valid_json_and_older_snapshots_fail_verification(tmp_path, attack):
    path = tmp_path / "data" / "revocations.jsonl"
    store.revoke(path, "one", "alice", "done", 1)
    original = path.read_bytes()
    store.revoke(path, "two", "alice", "done", 2)
    assert store.load_revoked(path) == {"one", "two"}
    if attack == "delete":
        path.unlink()
        path.with_suffix(".lock").unlink()
    else:
        path.write_bytes(original if attack == "rollback" else original.replace(b"one", b"new"))
    with pytest.raises(ValueError):
        store.load_revoked(path)
    with pytest.raises(ValueError):
        store.revoke(path, "three", "alice", "done", 3)


def test_cached_keyring_detects_rotation_or_deletion(tmp_path):
    key, priv = new_key("alice", signer.DEFAULT_ALG, 1)
    store.save_key(tmp_path, key, priv)
    assert key.kid in store.load_keyring(tmp_path)
    (tmp_path / f"{key.kid}.pub.json").unlink()
    assert not store.load_keyring(tmp_path)


def test_concurrent_agent_writes_and_rotation_are_visible(tmp_path):
    data = tmp_path / "data"
    with ThreadPoolExecutor(6) as pool:
        tokens = list(pool.map(lambda i: agents.add_agent(data, f"bot{i}", 10), range(20)))
    assert all(agents.authenticate(data, token)[0] == f"bot{i}" for i, token in enumerate(tokens))
    other = agents.add_agent(data, "bot0", 11, rotate=True)
    assert agents.authenticate(data, tokens[0])[0] is None
    assert agents.authenticate(data, other)[0] == "bot0"


def test_interrupted_write_never_accepts_unsealed_data(tmp_path, monkeypatch):
    data = tmp_path / "data"
    token = agents.add_agent(data, "bot", 1)
    original = integrity.atomic_write

    def fail_tag(path, content):
        if path.suffix == ".tag":
            raise OSError("disk full")
        original(path, content)

    monkeypatch.setattr(integrity, "atomic_write", fail_tag)
    with pytest.raises(OSError):
        agents.add_agent(data, "bot", 2, rotate=True)
    with pytest.raises(ValueError):
        agents.authenticate(data, token)
