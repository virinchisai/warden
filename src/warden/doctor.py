"""`warden doctor`: run it in the agent's environment to find ways around Warden.

Warden only controls what goes through it. This checks that the agent has no
other GitHub credential, cannot read Warden's keys or slips, and can reach the
proxy. FAIL means Warden can be bypassed; WARN means a gap to know about.
"""

import os
import shutil
import socket
import subprocess
from collections.abc import Callable
from pathlib import Path

TOKEN_VARS = ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GITHUB_PAT")


def _run(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.stdout + r.stderr
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _reachable(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), timeout=2).close()
        return True
    except OSError:
        return False


def run_checks(env: dict, warden_paths: list[Path], proxy: tuple[str, int] | None, network: bool = True,
               run: Callable[[list[str]], str] = _run, reachable: Callable[[str, int], bool] = _reachable,
               home: Path | None = None) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    leaked = [v for v in TOKEN_VARS if env.get(v)]
    out.append(("FAIL", "GitHub token in environment", ", ".join(leaked)) if leaked
               else ("OK", "GitHub token in environment", "none of " + ", ".join(TOKEN_VARS)))

    gh = shutil.which("gh", path=env.get("PATH"))
    status = run([gh, "auth", "status"]) if gh else ""
    out.append(("FAIL", "gh CLI logged in", "run the agent as a user without `gh auth login`")
               if "Logged in to" in status else ("OK", "gh CLI logged in", "no"))

    home = home or Path(env.get("HOME", "~")).expanduser()
    helper = run(["git", "config", "--get", "credential.helper"]).strip()
    if (home / ".git-credentials").exists() or helper:
        out.append(("WARN", "git credential store", f"helper={helper or '-'}; git may hold a GitHub credential"))
    else:
        out.append(("OK", "git credential store", "none"))

    for p in warden_paths:
        if p.exists() and os.access(p, os.R_OK):
            out.append(("FAIL", f"Warden files readable: {p}",
                        "the agent could read approver keys or slips; run Warden as another OS user"))
    if not warden_paths:
        out.append(("WARN", "Warden files readable", "no paths given; pass --keys-dir/--data-dir of the Warden host"))

    out.append(("OK", "agent token", "WARDEN_AGENT_TOKEN set") if env.get("WARDEN_AGENT_TOKEN")
               else ("WARN", "agent token", "WARDEN_AGENT_TOKEN not set"))
    if network and proxy:
        out.append(("OK", "proxy reachable", f"{proxy[0]}:{proxy[1]}") if reachable(*proxy)
                   else ("FAIL", "proxy reachable", f"cannot reach {proxy[0]}:{proxy[1]}"))
    if network:
        out.append(("WARN", "direct egress to api.github.com", "reachable: with no credential this allows only public reads; "
                    "block egress for full control") if reachable("api.github.com", 443)
                   else ("OK", "direct egress to api.github.com", "blocked"))
    return out
