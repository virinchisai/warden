"""Receipt log: signed, hash-chained, append-only; tampering is detected."""

import json

import pytest

from warden import signer
from warden.receipts import ReceiptLog, verify_log
from warden.slips import new_key, store

from fakes import FAKE_DIGEST, FakeSigner, fake_digest

T = 1_800_000_000
OWNER = "warden-proxy"


def record(i=0, decision="allow", issuer="alice@example.com", slip_id="s1"):
    return {
        "decision": decision, "rule": "allow:pulls:create" if decision == "allow" else "default-deny",
        "reason": "r", "slip_id": slip_id, "issuer": issuer, "agent_id": "claude-code",
        "method": "POST", "path": f"/repos/acme/api/pulls?i={i}", "action": "pulls:create",
        "repo": "acme/api", "context": {"base": "main"},
    }


@pytest.fixture
def proxy_key(tmp_path):
    key, priv = new_key("warden-proxy", signer.DEFAULT_ALG, T)
    store.save_key(tmp_path / "keys", key, priv)
    return key, priv


@pytest.fixture
def log_path(tmp_path, proxy_key):
    path = tmp_path / "data" / "receipts.jsonl"
    log = ReceiptLog(path, *proxy_key, signer.DEFAULT_DIGEST, clock=lambda: T)
    for i in range(3):
        log.append(record(i, decision="deny" if i == 1 else "allow"))
    log.close()
    return path


def keyring(tmp_path):
    return store.load_keyring(tmp_path / "keys")


def lines(path):
    return [json.loads(x) for x in path.read_text().splitlines()]


def write(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


def test_chain_links_and_verifies(tmp_path, log_path, proxy_key):
    rows = lines(log_path)
    assert [r["seq"] for r in rows] == [0, 1, 2]
    assert rows[0]["prev_hash"] == ""
    assert rows[1]["prev_hash"] == rows[0]["hash"] and rows[2]["prev_hash"] == rows[1]["hash"]
    assert rows[1]["decision"] == "deny" and rows[1]["issuer"] == "alice@example.com"
    assert rows[0]["kid"] == proxy_key[0].kid
    check = verify_log(log_path, keyring(tmp_path), OWNER)
    assert check.ok and check.count == 3 and check.head == rows[2]["hash"], check.error


def test_reopen_continues_chain(tmp_path, log_path, proxy_key):
    log = ReceiptLog(log_path, *proxy_key, signer.DEFAULT_DIGEST, clock=lambda: T)
    r = log.append(record(9))
    log.close()
    assert r.seq == 3 and r.prev_hash == lines(log_path)[2]["hash"]
    assert verify_log(log_path, keyring(tmp_path), OWNER).ok


def test_empty_or_missing_log_verifies(tmp_path):
    check = verify_log(tmp_path / "none.jsonl", {}, OWNER)
    assert check.ok and check.count == 0 and check.head == ""


def test_edited_receipt_detected(tmp_path, log_path):
    rows = lines(log_path)
    rows[1]["decision"] = "allow"
    write(log_path, rows)
    check = verify_log(log_path, keyring(tmp_path), OWNER)
    assert not check.ok and "seq 1" in check.error and "hash" in check.error


def test_edited_receipt_with_recomputed_hash_fails_signature(tmp_path, log_path):
    rows = lines(log_path)
    rows[2]["decision"] = "deny"
    payload = {k: v for k, v in rows[2].items() if k not in ("hash", "alg", "kid", "sig")}
    rows[2]["hash"] = signer.digest(signer.canonical(payload))
    write(log_path, rows)
    check = verify_log(log_path, keyring(tmp_path), OWNER)
    assert not check.ok and "seq 2" in check.error and "signature" in check.error


def test_deleted_receipt_detected(tmp_path, log_path):
    rows = lines(log_path)
    write(log_path, [rows[0], rows[2]])
    check = verify_log(log_path, keyring(tmp_path), OWNER)
    assert not check.ok and "seq" in check.error


def test_reordered_receipts_detected(tmp_path, log_path):
    rows = lines(log_path)
    write(log_path, [rows[0], rows[2], rows[1]])
    assert not verify_log(log_path, keyring(tmp_path), OWNER).ok


def test_garbage_line_detected(tmp_path, log_path):
    log_path.write_text(log_path.read_text() + "not json\n")
    check = verify_log(log_path, keyring(tmp_path), OWNER)
    assert not check.ok and "line 4" in check.error


def test_unknown_signing_key_detected(tmp_path, log_path):
    check = verify_log(log_path, {}, OWNER)
    assert not check.ok and "unknown key" in check.error


def test_second_writer_refused(log_path, proxy_key):
    first = ReceiptLog(log_path, *proxy_key, signer.DEFAULT_DIGEST)
    try:
        with pytest.raises(RuntimeError, match="in use"):
            ReceiptLog(log_path, *proxy_key, signer.DEFAULT_DIGEST)
    finally:
        first.close()


def test_open_refuses_corrupt_tail(log_path, proxy_key):
    log_path.write_text(log_path.read_text() + "not json\n")
    with pytest.raises(ValueError):
        ReceiptLog(log_path, *proxy_key, signer.DEFAULT_DIGEST)


def test_rotation_mixed_algorithms_in_one_chain(tmp_path, log_path, monkeypatch):
    monkeypatch.setitem(signer._SIGNERS, FakeSigner.alg_id, FakeSigner())
    monkeypatch.setitem(signer._DIGESTS, FAKE_DIGEST, fake_digest)
    key, priv = new_key("warden-proxy", FakeSigner.alg_id, T + 1)
    store.save_key(tmp_path / "keys", key, priv)

    log = ReceiptLog(log_path, key, priv, FAKE_DIGEST, clock=lambda: T)
    log.append(record(5))
    log.close()

    rows = lines(log_path)
    assert rows[2]["alg"] == signer.DEFAULT_ALG and rows[3]["alg"] == FakeSigner.alg_id
    assert rows[3]["hash"].startswith(FAKE_DIGEST + ":")
    assert verify_log(log_path, keyring(tmp_path), OWNER).ok


def test_receipt_signed_by_approver_key_rejected(tmp_path, log_path):
    """An approver's key sits in the same keyring; it must not be able to forge receipts."""
    alice, alice_priv = new_key("alice@example.com", signer.DEFAULT_ALG, T)
    store.save_key(tmp_path / "keys", alice, alice_priv)
    log_path.unlink()
    forged = ReceiptLog(log_path, alice, alice_priv, signer.DEFAULT_DIGEST, clock=lambda: T)
    forged.append(record())
    forged.close()
    check = verify_log(log_path, keyring(tmp_path), OWNER)
    assert not check.ok and "not receipt signer" in check.error
