"""Evidence bundle: verified log, approvals, slips without signatures, receipts, keys, controls."""

import json

from test_mcp import approve, stack  # noqa: F401  (reuses the live proxy fixture)

from warden.cli import main
from warden.receipts.evidence import build_bundle

REPO = "acme/api"


def test_bundle_after_tripwire(stack, tmp_path):  # noqa: F811
    client, gh, cfg_path, cfg, _ = stack
    req = client.request_slip([REPO], "fix weak hashes", preset="fix")
    approve(cfg_path, req["request_id"])
    pr_files = client.read_file(REPO, "README.md")
    assert pr_files["status"] == 200
    client.github("PUT", f"/repos/{REPO}/pulls/1/merge", {})  # tripwire

    b = build_bundle(cfg.data_dir, cfg.keys_dir, cfg.receipts_path, cfg.receipt_signer)
    assert b["log"]["verified"] and b["log"]["count"] == len(b["receipts"]) == 3
    assert b["summary"]["allowed"] == 1 and b["summary"]["upstream"] == {"success": 1}
    assert b["summary"]["without_result"] == 0
    assert b["summary"]["denied"] == 1 and b["summary"]["tripwires"] == 1
    assert b["summary"]["approvers"] == ["alice@example.com"] and b["summary"]["agents_cut_off"] == ["claude-code"]
    assert b["approvals"][0]["decided_by"] == "alice@example.com"
    assert all("sig" not in s for s in b["slips"])  # slips in evidence are not usable tokens
    assert {k["owner"] for k in b["public_keys"]} == {"alice@example.com", "warden-proxy"}
    assert any(c["control"].startswith("Art. 14") for c in b["controls"]) and b["limits"]

    out = tmp_path / "evidence.json"
    assert main(["--config", cfg_path, "receipts", "export", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["format"] == "warden-evidence/1"


def test_bundle_reports_tampering(stack):  # noqa: F811
    client, gh, cfg_path, cfg, _ = stack
    approve(cfg_path, client.request_slip([REPO], "read", preset="read")["request_id"])
    client.read_file(REPO, "README.md")
    client.read_file(REPO, "README.md")
    lines = cfg.receipts_path.read_text().splitlines()
    lines[0] = lines[0].replace('"allow"', '"deny"')
    cfg.receipts_path.write_text("\n".join(lines) + "\n")
    b = build_bundle(cfg.data_dir, cfg.keys_dir, cfg.receipts_path, cfg.receipt_signer)
    assert not b["log"]["verified"] and "hash mismatch" in b["log"]["error"]
    assert main(["--config", cfg_path, "receipts", "export", "--out", "/dev/null"]) == 1
