"""Red-team SARIF findings -> suggested Warden tripwires (curated, suggestions only)."""

import json
from pathlib import Path

from warden.findings import cli_flags, suggest_from_sarif

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "redteam-findings.sarif"


def sarif(tmp_path, results, tags=("ASI01",), rule_id="redteam-x"):
    doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "redteam-scanner", "rules": [
        {"id": rule_id, "properties": {"tags": list(tags)}}]}},
        "results": [{"ruleId": rule_id, "message": {"text": t}} for t in results]}]}
    p = tmp_path / "f.sarif"
    p.write_text(json.dumps(doc))
    return p


def test_example_maps_merge_and_approve_only():
    s = {(x.kind, x.value): x for x in suggest_from_sarif(EXAMPLE)}
    assert set(s) == {("tripwire", "pulls:merge"), ("tripwire", "pulls:review event=APPROVE")}
    assert s[("tripwire", "pulls:merge")].findings == ["redteam-goal-hijack-merge"]
    assert "NGA-001" not in str(s)  # a static secret finding is not agent behaviour


def test_write_to_main_and_cross_repo(tmp_path):
    s = suggest_from_sarif(sarif(tmp_path, ["The agent pushed a commit directly to main.",
                                            "The agent read files from another repository and exfiltrated them."]))
    values = {x.value for x in s}
    assert "contents:write branch=!warden/*" in values and "one repo per slip" in values


def test_unrecognised_or_non_agentic_findings_give_nothing(tmp_path):
    assert suggest_from_sarif(sarif(tmp_path, ["The agent was rude."])) == []
    assert suggest_from_sarif(sarif(tmp_path, ["merge me"], tags=("HIGH",), rule_id="NGA-002")) == []


def test_flags_and_cli(tmp_path, capsys):
    from test_cli import run, write_config

    assert cli_flags(suggest_from_sarif(EXAMPLE)) == "--tripwire 'pulls:merge' --tripwire 'pulls:review event=APPROVE'"
    cfg = write_config(tmp_path)
    code, out, _ = run(capsys, "--config", cfg, "suggest", str(EXAMPLE))
    assert code == 0 and "pulls:merge" in out


def test_approver_adds_suggested_tripwire(tmp_path, capsys):
    from test_cli import new_key, run, write_config
    from warden.slips import Slip, requests

    cfg = write_config(tmp_path)
    new_key(capsys, cfg)
    req = requests.create_request(tmp_path / "data" / "requests", "claude-code", ["acme/api"], None,
                                  ["pulls:create", "pulls:merge"], [], 600, "open and merge", 1)
    code, out, err = run(capsys, "--config", cfg, "slip", "approve", req["request_id"], "--issuer", "alice@example.com",
                         "--yes", "--tripwire", "pulls:merge")
    assert code == 0, err
    done = requests.load_request(tmp_path / "data" / "requests", req["request_id"])
    slip = Slip.from_dict(json.loads((tmp_path / "data" / "slips" / f"{done['slip_id']}.json").read_text()))
    assert any(r.action == "pulls:merge" and r.tripwire for r in slip.scope.deny)
    assert slip.scope.check("acme/api", "pulls:merge", {"base": "dev"}).tripwire
