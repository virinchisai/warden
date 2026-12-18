"""Storage loss and proxy restarts must never restore a revoked grant."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from warden import signer
from warden.proxy import Enforcer
from warden.slips import agents, build_scope, issue_slip, new_key, store


def no_disk(*args, **kwargs):
    raise OSError("disk full")


@pytest.fixture
def state(tmp_path):
    keys, path = tmp_path / "keys", tmp_path / "revocations.jsonl"
    key, private = new_key("alice", signer.DEFAULT_ALG, 100)
    store.save_key(keys, key, private)

    def sign(agent="bot", ts=100):
        return issue_slip(agent, key, private, build_scope(["acme/api"], "fix"), 600, ts)

    def start():
        enforcer = Enforcer(keys, path, lambda *_: "main", clock=lambda: 110, approvers=frozenset({"alice"}))
        enforcer.start()
        return enforcer

    return start, sign, path


def read(proxy, slip):
    return proxy.decide("GET", "/repos/acme/api/pulls", slip.to_token(), slip.agent_id, b"").decision


def test_failed_trip_latches_and_recovery_revokes_old_grants(state, monkeypatch):
    start, sign, path = state
    proxy, slip = start(), sign()
    with monkeypatch.context() as m:
        m.setattr(store, "revoke", no_disk)
        outcome = proxy.decide("PUT", "/repos/acme/api/pulls/1/merge", slip.to_token(), "bot", b"{}")
    assert outcome.decision.tripwire and not outcome.decision.allowed
    assert proxy.halted.is_set() and read(proxy, sign("other")).rule == "storage-failure"
    proxy.close()
    recovered = start()
    assert not read(recovered, slip).allowed
    assert store.load_revoked(path).covers(slip)
    recovered.clock = lambda: 111
    assert read(recovered, sign(ts=111)).allowed
    recovered.close()


def test_crash_recovery_and_clean_restart(state):
    start, sign, _ = state
    proxy, slip = start(), sign()
    proxy.close()
    assert read(start(), slip).allowed
    # Simulate process loss by leaving the marker in place.
    assert not read(start(), slip).allowed


def test_partial_kill_switch_disables_even_direct_slips(state, monkeypatch):
    start, sign, path = state
    proxy, slip = start(), sign()
    token = agents.add_agent(path.parent, "bot", 100)
    with monkeypatch.context() as m:
        m.setattr(store, "revoke", no_disk)
        with pytest.raises(OSError):
            agents.disable_agent(path.parent, path, "bot", "alice", "", 108)
    assert agents.authenticate(path.parent, token)[0] is None
    assert read(proxy, slip).rule == "agent-disabled"
    agents.add_agent(path.parent, "bot", 109, rotate=True)
    with pytest.raises(ValueError, match="incomplete"):
        agents.enable_agent(path.parent, "bot")
    agents.disable_agent(path.parent, path, "bot", "alice", "", 110)
    agents.enable_agent(path.parent, "bot")
    assert not read(proxy, slip).allowed


def test_concurrent_revoke_and_missing_log(state):
    start, sign, path = state
    proxy = start()
    # A different writer may have opened the lock before it acquired the flock.
    path.with_suffix(".lock").touch()
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda i: store.revoke(path, str(i), "alice", "", 100), range(20)))
    assert len(store.load_revoked(path)) == 20
    path.unlink()
    assert read(proxy, sign()).rule == "storage-failure"
    with pytest.raises(ValueError, match="missing"):
        start()
    with pytest.raises(ValueError, match="missing"):
        store.revoke(path, "another", "alice", "", 111)


@pytest.mark.parametrize("contents", ["", '{"slip_id":null}', '{"slip_id":"s","agent_id":"bot","ts":true}'])
def test_invalid_revocation_state_is_not_an_empty_set(state, contents):
    start, sign, path = state
    proxy = start()
    path.write_text(contents)
    assert read(proxy, sign()).rule == "storage-failure"
