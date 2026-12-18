import json
from dataclasses import replace

import pytest

from test_receipts import OWNER, log_path, proxy_key, record  # noqa: F401
from warden import config, signer
from warden.cli import CliError, build_proxy, main
from warden.receipts import ReceiptLog, verify_log
from warden.receipts.checkpoint import verify_bundle
from warden.slips import store


@pytest.fixture
def export(tmp_path, log_path):  # noqa: F811
    cfg = tmp_path / "warden.toml"
    cfg.write_text(f'[paths]\ndata_dir="{log_path.parent}"\nkeys_dir="{tmp_path / "keys"}"\n')
    evidence, checkpoint = tmp_path / "bundle.json", tmp_path / "trusted.json"
    args = ["--config", str(cfg), "receipts"]
    assert main([*args, "export", "--out", str(evidence), "--checkpoint-out", str(checkpoint)]) == 0
    return args, evidence, checkpoint, log_path


def test_portable_evidence_without_proxy_or_keys(export, tmp_path, monkeypatch):
    args, evidence, checkpoint, _ = export
    monkeypatch.setenv("WARDEN_CONFIG", str(tmp_path / "missing-config"))
    assert main(["receipts", "verify-bundle", str(evidence), "--checkpoint", str(checkpoint)]) == 0
    assert set(json.loads(checkpoint.read_text())) == {"format", "signer", "count", "head", "bundle_digest"}
    original = checkpoint.read_bytes()
    assert main([*args, "export", "--out", str(tmp_path / "new"), "--checkpoint-out", str(checkpoint)]) == 2
    assert checkpoint.read_bytes() == original


@pytest.mark.parametrize("field", ["summary", "receipts", "public_keys", "approvals"])
def test_detects_edited_evidence_metadata_and_receipts(export, field):
    _, evidence, checkpoint, _ = export
    data = json.loads(evidence.read_text())
    data[field] = "edited"
    evidence.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="differs"):
        verify_bundle(evidence, checkpoint)


def test_offline_verifier_rechecks_signatures_even_for_matching_digest(export):
    _, evidence, checkpoint, _ = export
    data = json.loads(evidence.read_text())
    data["receipts"][0]["sig"] = ""
    evidence.write_text(json.dumps(data))
    anchor = json.loads(checkpoint.read_text())
    anchor["bundle_digest"] = signer.digest(signer.canonical(data))
    checkpoint.write_text(json.dumps(anchor))
    with pytest.raises(ValueError, match="signature"):
        verify_bundle(evidence, checkpoint)


def test_valid_growth_then_truncated_tail_and_startup_refusal(export, proxy_key):  # noqa: F811
    args, _, checkpoint, log = export
    writer = ReceiptLog(log, *proxy_key, signer.DEFAULT_DIGEST)
    writer.append(record(3))
    writer.close()
    verify = [*args, "verify", "--checkpoint", str(checkpoint)]
    assert main(verify) == 0
    log.write_text(log.read_text().splitlines()[0] + "\n")
    cfg = replace(config.load(args[1]), proxy_port=0, checkpoint=checkpoint)
    assert verify_log(log, store.load_keyring(cfg.keys_dir), OWNER).ok
    assert main(verify) == 1
    with pytest.raises(CliError, match="shorter"):
        build_proxy(cfg, token=None)
    log.unlink()
    assert main(verify) == 1


def test_reject_partial_bundle_and_bad_checkpoint(export, tmp_path):
    args, _, checkpoint, _ = export
    out = tmp_path / "partial.json"
    assert main([*args, "export", "--slip", "s1", "--out", str(out),
                 "--checkpoint-out", str(tmp_path / "other.json")]) == 2
    assert not out.exists()
    anchor = json.loads(checkpoint.read_text())
    anchor["head"] = "wrong"
    checkpoint.write_text(json.dumps(anchor))
    assert main([*args, "verify", "--checkpoint", str(checkpoint)]) == 1
    checkpoint.write_text("{}")
    assert main([*args, "verify", "--checkpoint", str(checkpoint)]) == 2
