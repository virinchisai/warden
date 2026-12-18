"""Closed loop must pass: finding reproduced, tripwire suggested and approved, re-test blocked, evidence verified."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_closed_loop_demo_passes(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "closed_loop_demo.py"), "--workdir", str(tmp_path / "d")],
                       capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "Demo passed" in r.stdout and "FAIL:" not in r.stdout and "wag_" not in r.stdout
