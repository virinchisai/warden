"""The end-to-end demo must pass: PR allowed, merge to main blocked, receipts verify, tampering caught."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_demo_passes(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "demo.py"), "--workdir", str(tmp_path / "demo")],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Demo passed" in r.stdout and "FAIL:" not in r.stdout
