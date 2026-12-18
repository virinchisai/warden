"""File store: keyring, signing-key selection, revocation list."""

import pytest

from warden import signer
from warden.slips import new_key, store


def test_find_signing_key_picks_newest_for_owner_and_alg(tmp_path):
    alg = signer.DEFAULT_ALG
    old, old_priv = new_key("alice@example.com", alg, 100)
    new, new_priv = new_key("alice@example.com", alg, 200)
    bob, bob_priv = new_key("bob@example.com", alg, 300)
    for k, p in ((old, old_priv), (new, new_priv), (bob, bob_priv)):
        store.save_key(tmp_path, k, p)

    assert store.find_signing_key(tmp_path, "alice@example.com", alg) == new
    assert store.find_signing_key(tmp_path, "alice@example.com", "other-alg") is None
    assert store.load_private_key(tmp_path, new.kid) == new_priv
    assert set(store.load_keyring(tmp_path)) == {old.kid, new.kid, bob.kid}


def test_keyring_of_missing_dir_is_empty(tmp_path):
    assert store.load_keyring(tmp_path / "none") == {}


def test_revocations_append_and_load(tmp_path):
    path = tmp_path / "data" / "revocations.jsonl"
    assert store.load_revoked(path) == set()
    store.revoke(path, "s1", "alice@example.com", "done", 1)
    store.revoke(path, "s2", "alice@example.com", "", 2)
    assert store.load_revoked(path) == {"s1", "s2"}


def test_corrupt_revocation_file_fails_closed(tmp_path):
    path = tmp_path / "revocations.jsonl"
    path.write_text('{"slip_id": "s1"}\nnot json\n')
    with pytest.raises(ValueError):
        store.load_revoked(path)
