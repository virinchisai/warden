import json
import subprocess
import sys
from pathlib import Path

from warden.receipts.checkpoint import verify_bundle

ROOT = Path(__file__).resolve().parents[1]


def test_pilot_produces_only_public_demo_evidence(tmp_path):
    out = tmp_path / "report"
    command = [sys.executable, str(ROOT / "scripts/pilot_demo.py"), "--out", str(out)]
    run = subprocess.run(command, capture_output=True, text=True, timeout=180)
    assert run.returncode == 0, run.stdout[-500:] + run.stderr[-1500:]
    assert "Verified 14 signed receipts offline" in run.stdout
    assert {p.name for p in out.iterdir()} == {"index.html", "evidence.json", "checkpoint.json"}
    assert verify_bundle(out / "evidence.json", out / "checkpoint.json").ok
    payload = (out / "evidence.json").read_text()
    assert "wag_" not in payload and "proxy-only-token" not in payload
    assert all("sig" not in s for s in json.loads(payload)["slips"])
    report = (out / "index.html").read_text()
    assert "Merge blocked" in report and "14 signed receipts" in report
    assert 'href="evidence.json"' in report and 'href="checkpoint.json"' in report
    repeated = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert repeated.returncode != 0 and (out / "evidence.json").read_text() == payload
