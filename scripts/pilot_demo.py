"""Run a scripted MCP task, check the signed evidence and leave only review artifacts."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    proc = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=180,
                          env={"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "")})
    if proc.returncode:
        raise SystemExit(f"Demo failed. Last output:\n{(proc.stdout + proc.stderr)[-1500:]}")


def render(bundle):
    rows = bundle["receipts"]
    created = next(r for r in rows if r["action"] == "pulls:create" and r["decision"] == "allow")
    result = next(r for r in rows if r["context"].get("decision_hash") == created["hash"])
    blocked = next(r for r in rows if r["action"] == "pulls:merge" and r["decision"] == "deny")
    after = rows[-1]
    approval = next(a for a in bundle["approvals"] if a["slip_id"] == created["slip_id"])
    if not (approval["status"] == "approved" and approval["decided_by"] == created["issuer"]
            and created["seq"] < result["seq"] < blocked["seq"] < after["seq"]
            and result["context"].get("http_status") == 201
            and blocked["slip_id"] == created["slip_id"] and "Tripwire" in blocked["reason"]
            and after["decision"] == "deny" and after["rule"] == "no-slip"
            and after["agent_id"] == created["agent_id"] in bundle["summary"]["agents_cut_off"]
            and bundle["summary"]["without_result"] == 0):
        raise SystemExit("The recorded decisions did not match the expected walkthrough.")

    template = Template((ROOT / "scripts" / "pilot_report.html").read_text())
    return template.substitute(
        repo=escape(created["repo"]), agent=escape(created["agent_id"]), issuer=escape(created["issuer"]),
        slip=escape(created["slip_id"]), target=escape(blocked["path"]), rule=escape(blocked["rule"]),
        count=len(rows), timestamp=escape(bundle["generated_at"][:19].replace("T", " ")),
        head=escape(bundle["log"]["head"]), number=result["seq"], trip=blocked["seq"], followup=after["seq"],
        allowed=bundle["summary"]["allowed"], denied=bundle["summary"]["denied"],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="new directory for the report, evidence and demo checkpoint")
    out = parser.parse_args().out
    if out is None:
        (ROOT / "data").mkdir(exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix="pilot-", dir=ROOT / "data"))
    else:
        if out.exists():
            raise SystemExit("Choose a new output directory. Existing files are preserved.")
        out.mkdir(mode=0o700, parents=True)
    out = out.resolve()
    bundle, checkpoint = out / "evidence.json", out / "checkpoint.json"
    print("Warden  /  Local pilot  /  Simulated GitHub", flush=True)
    print("1  Approve a fix for acme/api using a temporary approver key.", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "scenario"
        run(str(ROOT / "scripts" / "crypto_fix_demo.py"), "--workdir", str(work))
        run("-m", "warden.cli", "--config", str(work / "warden.toml"), "receipts", "export",
            "--out", str(bundle), "--checkpoint-out", str(checkpoint))
    # The gateway state and all private keys are gone before this verification.
    run("-m", "warden.cli", "receipts", "verify-bundle", str(bundle), "--checkpoint", str(checkpoint))
    evidence = json.loads(bundle.read_text())
    report = out / "index.html"
    report.write_text(render(evidence), encoding="utf-8")
    print("2  Pull request opened on the simulated repository (HTTP 201).")
    print("3  Merge blocked. Warden revoked the slip and refused the next read.")
    print(f"4  Verified {len(evidence['receipts'])} signed receipts offline.")
    print(f"Open {os.path.relpath(report)}")


if __name__ == "__main__":
    main()
