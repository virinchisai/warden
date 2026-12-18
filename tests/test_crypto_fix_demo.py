"""The crypto-fix demo must pass: MCP agent fixes weak hashes, merge trips the wire, receipts verify."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_crypto_fix_demo_passes(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "crypto_fix_demo.py"), "--workdir", str(tmp_path / "d")],
                       capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "Demo passed" in r.stdout and "FAIL:" not in r.stdout
    assert "\\x0a" not in r.stdout
