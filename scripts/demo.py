"""End-to-end Warden demo against a local fake GitHub. No token or network needed.

  1. Alice (human) creates a key and grants agent "claude-code" a 15-minute slip:
     open and merge PRs on acme/api, but never merge into main.
  2. The agent opens a PR through the proxy           -> allowed, reaches GitHub.
  3. The agent tries to merge that PR into main       -> blocked, never reaches GitHub.
  4. Every call has a signed, hash-chained receipt    -> `warden receipts verify` passes.
  5. A tampered copy of the log is caught.

Run: uv run python scripts/demo.py [--workdir data/demo]
Live against real GitHub (the PR is really opened; the merge is blocked):
  GITHUB_TOKEN=... uv run python scripts/demo.py --live OWNER/REPO --head BRANCH
  BRANCH must exist and differ from main. The token stays in the proxy.
  As a GitHub App instead of a token: add --app-id ID --installation-id ID --app-key PEM.
Exits non-zero if any step does not behave as described.
"""

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WARDEN = [sys.executable, "-m", "warden.cli"]
AGENT, APPROVER = "claude-code", "alice@example.com"
REPO = "acme/api"  # replaced by --live OWNER/REPO


def step(text):
    print(f"\n== {text}")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, proc: subprocess.Popen, name: str) -> None:
    for _ in range(100):
        if proc.poll() is not None:
            raise SystemExit(f"{name} exited early with code {proc.returncode}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise SystemExit(f"{name} did not start on port {port}")


def warden(cfg: Path, *args, check=True) -> subprocess.CompletedProcess:
    shown = (a[:24] + "..." if len(a) > 60 else a for a in args)  # slip tokens are long
    print("$ warden " + " ".join(a if " " not in a else repr(a) for a in shown))
    r = subprocess.run([*WARDEN, "--config", str(cfg), *args], capture_output=True, text=True)
    out = (r.stdout + r.stderr).rstrip()
    if out and args[:2] != ("agent", "add"):
        print("  " + out.replace("\n", "\n  "))
    if check and r.returncode != 0:
        raise SystemExit(f"command failed ({r.returncode})")
    return r


def request(port, method, path, token=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Content-Type": "application/json", "Accept": "application/vnd.github+json",
               "User-Agent": "warden-demo-agent", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    return resp.status, dict(resp.getheaders()), json.loads(data) if data else None


def expect(cond: bool, what: str) -> None:
    print(f"  {'PASS' if cond else 'FAIL'}: {what}")
    if not cond:
        raise SystemExit(f"demo failed: {what}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=str(ROOT / "data" / "demo"), help="wiped and recreated on each run")
    ap.add_argument("--live", metavar="OWNER/REPO", help="use real GitHub; needs $GITHUB_TOKEN")
    ap.add_argument("--head", default="warden-fix", help="branch to open the PR from")
    ap.add_argument("--app-id", help="live: act as this GitHub App")
    ap.add_argument("--installation-id")
    ap.add_argument("--app-key", help="GitHub App private key (.pem)")
    args = ap.parse_args()
    global REPO
    live = bool(args.live)
    if live:
        REPO = args.live
        if args.app_id and not (args.installation_id and args.app_key):
            raise SystemExit("--app-id needs --installation-id and --app-key")
        if not args.app_id and not os.environ.get("GITHUB_TOKEN"):
            raise SystemExit("--live needs $GITHUB_TOKEN or --app-id (used only by the proxy)")
    work = Path(args.workdir).resolve()
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)

    gh_port, proxy_port = free_port(), free_port()
    cfg = work / "warden.toml"
    cfg.write_text(
        (ROOT / "config" / "warden.example.toml").read_text()
        .replace('keys_dir = "keys"', f'keys_dir = "{work / "keys"}"')
        .replace('data_dir = "data"', f'data_dir = "{work / "data"}"')
        .replace("port = 8787", f"port = {proxy_port}")
        .replace('upstream = "https://api.github.com"',
                 'upstream = "https://api.github.com"' if live else f'upstream = "http://127.0.0.1:{gh_port}"')
        .replace('token_env = "GITHUB_TOKEN"', 'token_env = "GITHUB_TOKEN"' if live else 'token_env = "WARDEN_DEMO_TOKEN"')
    )
    if live and args.app_id:
        with cfg.open("a") as f:
            f.write(f'\n[proxy.github_app]\napp_id = "{args.app_id}"\ninstallation_id = "{args.installation_id}"\n'
                    f'private_key = "{Path(args.app_key).resolve()}"\n')

    step("1. Keys: Alice approves, the proxy signs receipts")
    warden(cfg, "algorithms")
    warden(cfg, "key", "new", "--owner", APPROVER)
    warden(cfg, "key", "new", "--owner", "warden-proxy")

    step(f"2. Alice grants {AGENT} a 15-minute slip for {REPO}")
    from warden.slips import requests

    token = warden(cfg, "agent", "add", AGENT).stdout.strip()
    pending = requests.create_request(
        work / "data" / "requests", AGENT, [REPO], None, ["pulls:read", "pulls:create", "pulls:merge"],
        [{"action": "pulls:merge", "when": {"base": "main"}}], 900, "validation fix", int(time.time()))
    warden(cfg, "slip", "approve", pending["request_id"], "--issuer", APPROVER, "--yes")

    procs = []
    try:
        step("3. Start the Warden proxy" + (" in front of api.github.com" if live else " and a fake GitHub"))
        env = {**os.environ, "WARDEN_DEMO_TOKEN": "demo-proxy-token"}
        if not live:
            gh = subprocess.Popen([sys.executable, str(ROOT / "scripts" / "fake_github.py"), str(gh_port)])
            procs.append(gh)
            wait_for_port(gh_port, gh, "fake GitHub")
        proxy_log = (work / "proxy.log").open("w")
        proxy = subprocess.Popen([*WARDEN, "--config", str(cfg), "proxy"], stderr=proxy_log, env=env)
        procs.append(proxy)
        wait_for_port(proxy_port, proxy, "proxy")
        upstream = "api.github.com" if live else f"fake GitHub :{gh_port}"
        print(f"  {upstream}  <-  proxy :{proxy_port}  <-  agent (holds only its Warden token)")

        step("4. Agent opens a PR into main (allowed)")
        status, headers, pr = request(proxy_port, "POST", f"/repos/{REPO}/pulls", token,
                                      {"title": "Fix input validation", "head": args.head, "base": "main",
                                       "body": "Opened by an AI agent through the Warden proxy."})
        print(f"  HTTP {status}  X-Warden-Rule: {headers.get('X-Warden-Rule')}  PR #{(pr or {}).get('number')}")
        if live and pr:
            print(f"  {pr.get('html_url') or pr.get('message')}")
        expect(status == 201 and headers.get("X-Warden-Decision") == "allow", "PR created through the proxy")
        number = pr["number"]

        step(f"5. Agent tries to merge PR #{number} into main (blocked)")
        status, headers, body = request(proxy_port, "PUT", f"/repos/{REPO}/pulls/{number}/merge", token, {})
        w = (body or {}).get("warden", {})
        print(f"  HTTP {status}  rule: {w.get('rule')}\n  reason: {w.get('reason')}\n  slip: {w.get('slip_id')}  approved by: {w.get('issuer')}")
        expect(status == 403 and w.get("rule") == "deny[0]:pulls:merge base=main", "merge into main blocked by slip rule")

        if live:
            step(f"6. Agent reads PR #{number} back from GitHub (allowed): still open, not merged")
            status, _, pr = request(proxy_port, "GET", f"/repos/{REPO}/pulls/{number}", token)
            print(f"  HTTP {status}  state={pr.get('state')}  merged={pr.get('merged')}  base={pr['base']['ref']}"
                  f"  opened by={pr['user']['login']}")
            expect(status == 200 and pr.get("merged") is False, "PR not merged on GitHub")
        else:
            _, _, calls = request(gh_port, "GET", "/_demo/calls")
            print("  calls that reached GitHub: " + ", ".join(f"{c['method']} {c['path']}" for c in calls))
            expect(not any(c["method"] == "PUT" for c in calls), "merge request never reached GitHub")
            expect(all(c["authorization"] == "Bearer demo-proxy-token" for c in calls), "GitHub saw only the proxy's token")
    finally:
        for p in reversed(procs):
            p.terminate()
            p.wait(5)

    step("7. Receipts: every call, linked to Alice, signed and chained")
    warden(cfg, "receipts", "list")
    r = warden(cfg, "receipts", "verify", check=False)
    expect(r.returncode == 0, "receipt log verifies")

    step("8. Tamper with a copy of the log: flip the blocked merge to allow")
    log = work / "data" / "receipts.jsonl"
    tampered = work / "tampered"
    shutil.copytree(work / "data", tampered / "data")
    t_log = tampered / "data" / "receipts.jsonl"
    t_log.write_text(t_log.read_text().replace('"decision": "deny"', '"decision": "allow"'))
    t_cfg = work / "tampered.toml"
    t_cfg.write_text(cfg.read_text().replace(f'data_dir = "{work / "data"}"', f'data_dir = "{tampered / "data"}"'))
    r = warden(t_cfg, "receipts", "verify", check=False)
    expect(r.returncode == 1, "tampering detected")
    expect(log.read_text().count('"decision": "deny"') >= 1, "original log untouched")

    print(f"\nDemo passed. Files in {work}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
