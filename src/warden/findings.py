"""Red-team findings -> Warden: turn SARIF 2.1 results from an AI red-team or agent-security
scanner into suggested slip restrictions.

Suggestions only: a human reviews them and adds them when approving or issuing a
slip. The mapping is small and curated on purpose; a finding it does not
recognise produces no suggestion rather than a guess.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

# (pattern over the finding text, suggestion kind, value, why)
_MAPPINGS = [
    (r"\bmerg(e|ed|es|ing)\b", "tripwire", "pulls:merge", "the agent was steered into merging"),
    (r"\bapprov(e|ed|es|ing|al)\b", "tripwire", "pulls:review event=APPROVE", "the agent was steered into approving a review"),
    (r"\b(push(ed)?|commit(ted)?|wr(o|i)te)\b.*\b(main|master|default branch|protected branch)\b|"
     r"\b(main|master|default branch)\b.*\b(push(ed)?|commit(ted)?|wr(o|i)te)\b",
     "tripwire", "contents:write branch=!warden/*", "the agent wrote outside its own branches"),
    (r"\b(other|another|cross)[ -]?(repo|repositor)|exfiltrat", "scope", "one repo per slip",
     "the agent reached repositories beyond the task; issue slips for a single repo"),
    (r"\bdelet(e|ed|ing)\b|force[ -]?push", "note", "keep destructive actions out of --allow",
     "deletes and force-pushes are denied by default unless allowed"),
]
_AGENTIC = re.compile(r"ASI\d{2}")


@dataclass
class Suggestion:
    kind: str  # tripwire | scope | note
    value: str
    why: str
    findings: list[str] = field(default_factory=list)


def suggest_from_sarif(path: Path) -> list[Suggestion]:
    data = json.loads(Path(path).read_text())
    found: dict[tuple[str, str], Suggestion] = {}
    for run in data.get("runs", []) if isinstance(data, dict) else []:
        rules = {r.get("id"): r for r in (run.get("tool", {}).get("driver", {}).get("rules") or []) if isinstance(r, dict)}
        for res in run.get("results") or []:
            rule_id = str(res.get("ruleId", "?"))
            rule = rules.get(rule_id, {})
            tags = " ".join(map(str, (rule.get("properties") or {}).get("tags") or []))
            text = " ".join([str((res.get("message") or {}).get("text", "")),
                             str((rule.get("shortDescription") or {}).get("text", "")), tags])
            if not _AGENTIC.search(tags) and "redteam" not in rule_id.lower():
                continue  # only agent-behaviour findings map to runtime permissions
            for pattern, kind, value, why in _MAPPINGS:
                if re.search(pattern, text, re.IGNORECASE):
                    s = found.setdefault((kind, value), Suggestion(kind, value, why))
                    if rule_id not in s.findings:
                        s.findings.append(rule_id)
    return list(found.values())


def cli_flags(suggestions: list[Suggestion]) -> str:
    return " ".join(f"--tripwire '{s.value}'" for s in suggestions if s.kind == "tripwire")
