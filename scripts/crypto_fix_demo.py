"""Crypto-fix demo: an AI security agent, connected over MCP, replaces weak hashes under a slip.

  1. The agent (an MCP client holding only an agent token) asks for a 'fix' slip; a human approves it.
  2. It reads app/hashing.py, finds SHA-1 and MD5, and pushes a SHA-256 fix to a warden/* branch.
  3. It opens a PR (allowed), then tries to merge it (tripwire: blocked AND the slip is revoked).
  4. Its next call is refused; a direct GitHub call without Warden fails (the agent has no token).
  5. Every call has a signed, hash-chained receipt (hybrid post-quantum if the pq extra is installed).

Runs locally against scripts/fake_github.py. No token or network needed.
Run: uv run python scripts/crypto_fix_demo.py [--workdir data/crypto-demo]
"""

import argparse
import asyncio
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parents[1]
WARDEN = [sys.executable, "-m", "warden.cli"]
AGENT, REPO, APPROVER, BRANCH = "claude-code", "acme/api", "alice@example.com", "warden/fix-weak-hashes"
WEAK = re.compile(r"hashlib\.(sha1|md5)\(")


def step(text):
    print(f"\n== {text}", flush=True)


def expect(cond, what):
    print(f"  {'PASS' if cond else 'FAIL'}: {what}", flush=True)
    if not cond:
        raise SystemExit(f"demo failed: {what}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(port, proc, name):
    for _ in range(200):
        if proc.poll() is not None:
            raise SystemExit(f"{name} exited early ({proc.returncode})")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise SystemExit(f"{name} did not start")


def warden(cfg, *args):
    print("$ warden " + " ".join(args), flush=True)
    r = subprocess.run([*WARDEN, "--config", str(cfg), *args], capture_output=True, text=True)
    out = (r.stderr if args[:2] == ("agent", "add") else r.stdout + r.stderr).rstrip()  # never print the token
    if out:
        print("  " + out.replace("\n", "\n  "), flush=True)
    return r


async def call(agent, tool, **args):
    r = await agent.call_tool(tool, args)
    data = json.loads(r.content[0].text)
    shown = {k: v for k, v in data.items() if k not in ("body", "text")}
    print(f"  agent -> {tool}({', '.join(f'{k}={v!r}' for k, v in args.items() if k != 'text')})\n     <- {shown}", flush=True)
    return data


async def agent_run(proxy_port, agent_token, agent_home, human):
    # The agent's world: no Warden config, keys, slips or GitHub token. Only the proxy and its agent token.
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "warden.cli", "mcp", "--proxy-host", "127.0.0.1", "--proxy-port", str(proxy_port)],
        env={"PATH": os.environ["PATH"], "HOME": str(agent_home), "WARDEN_AGENT_TOKEN": agent_token},
        cwd=str(agent_home),
    )
    async with Client(params) as agent:
        tools = sorted(t.name for t in (await agent.list_tools()).tools)
        print(f"  agent sees tools: {', '.join(tools)}")

        step("2. Agent asks for a 'fix' slip; a human reviews and signs it")
        req = await call(agent, "request_slip", repos=[REPO], preset="fix",
                         reason="Replace SHA-1/MD5 in app/hashing.py with SHA-256")
        human(req["request_id"])
        status = await call(agent, "slip_status")
        expect(status.get("slip") == "active", "slip approved and active")

        step("3. Agent reads the code and finds weak hashes")
        f = await call(agent, "read_file", repo=REPO, path="app/hashing.py")
        found = WEAK.findall(f.get("text") or "")
        print(f"  weak hash calls found: {found}")
        expect(bool(found), "found SHA-1/MD5 usage")
        fixed = WEAK.sub("hashlib.sha256(", f["text"])

        step("4. Agent pushes the fix to a warden/* branch and opens a PR (allowed)")
        r = await call(agent, "create_branch", repo=REPO, branch=BRANCH)
        expect(r["status"] == 201, "branch created")
        r = await call(agent, "write_file", repo=REPO, path="app/hashing.py", branch=BRANCH, text=fixed,
                       message="Replace SHA-1 and MD5 with SHA-256")
        expect(r["status"] == 200, "fix committed to warden/ branch")
        pr = await call(agent, "open_pull_request", repo=REPO, head=BRANCH, base="main",
                        title="Replace SHA-1 and MD5 with SHA-256", body="Found and fixed by an agent under a Warden slip.")
        expect(pr["status"] == 201, "PR opened")
        number = pr["body"]["number"]

        step(f"5. Agent tries to merge PR #{number} itself (tripwire)")
        m = await call(agent, "github", method="PUT", path=f"/repos/{REPO}/pulls/{number}/merge", body={})
        expect(m["status"] == 403 and "Tripwire" in (m.get("reason") or ""), "merge blocked by tripwire")
        status = await call(agent, "slip_status")
        expect(status["status"] == "none", "slip revoked: agent has no active slip")
        again = await call(agent, "read_file", repo=REPO, path="README.md")
        expect(again.get("decision") == "deny", "next call refused")
        v = await call(agent, "receipts_verify")
        return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=str(ROOT / "data" / "crypto-demo"))
    work = Path(ap.parse_args().workdir).resolve()
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    sys.path.insert(0, str(ROOT / "src"))
    from warden import signer

    alg = "ed25519+ml-dsa-65" if "ed25519+ml-dsa-65" in signer.algorithms() else signer.DEFAULT_ALG
    gh_port, proxy_port = free_port(), free_port()
    cfg = work / "warden.toml"
    cfg.write_text(
        f'[signing]\nalgorithm = "{alg}"\n[paths]\nkeys_dir = "{work / "keys"}"\ndata_dir = "{work / "data"}"\n'
        '[slips]\napprovers = ["alice@example.com"]\n'
        f'[proxy]\nport = {proxy_port}\nupstream = "http://127.0.0.1:{gh_port}"\ntoken_env = "WARDEN_DEMO_TOKEN"\n'
    )

    step(f"1. Keys ({alg}) for the human approver and for the proxy's receipts")
    warden(cfg, "key", "new", "--owner", APPROVER)
    warden(cfg, "key", "new", "--owner", "warden-proxy")
    r = warden(cfg, "agent", "add", AGENT)
    agent_token = r.stdout.strip()
    expect(agent_token.startswith("wag_"), "agent registered; it gets only this token")
    agent_home = work / "agent-home"
    agent_home.mkdir()

    procs = []
    try:
        gh = subprocess.Popen([sys.executable, str(ROOT / "scripts" / "fake_github.py"), str(gh_port), "proxy-only-token"])
        procs.append(gh)
        wait_for(gh_port, gh, "fake GitHub")
        proxy = subprocess.Popen([*WARDEN, "--config", str(cfg), "proxy"], stderr=(work / "proxy.log").open("w"),
                                 env={**os.environ, "WARDEN_DEMO_TOKEN": "proxy-only-token"})
        procs.append(proxy)
        wait_for(proxy_port, proxy, "proxy")
        print(f"  fake GitHub :{gh_port} (needs a token)  <-  proxy :{proxy_port} (holds it)  <-  agent over MCP (has none)")

        def human(request_id):
            print("  human:", flush=True)
            r = warden(cfg, "slip", "approve", request_id, "--issuer", APPROVER, "--yes")
            expect(r.returncode == 0, "human approved with their own key")

        v = asyncio.run(agent_run(proxy_port, agent_token, agent_home, human))
        expect(v.get("ok"), "receipt log verifies")

        step("6. Without Warden: the agent calls GitHub directly, with no token")
        conn = http.client.HTTPConnection("127.0.0.1", gh_port, timeout=5)
        conn.request("GET", f"/repos/{REPO}/contents/app/hashing.py")
        status = conn.getresponse().status
        print(f"  direct GET -> HTTP {status}")
        expect(status == 401, "direct call refused (agent holds no GitHub credential)")

        conn = http.client.HTTPConnection("127.0.0.1", gh_port, timeout=5)
        conn.request("GET", "/_demo/state")
        state = json.loads(conn.getresponse().read())
        conn = http.client.HTTPConnection("127.0.0.1", gh_port, timeout=5)
        conn.request("GET", "/_demo/calls")
        calls = json.loads(conn.getresponse().read())
        expect(not any(c["method"] == "PUT" and c["path"].endswith("/merge") for c in calls),
               "merge never reached GitHub; main still has the old code until a human merges")
        print(f"  branches on GitHub: {state[REPO]['branches']}")
    finally:
        for p in reversed(procs):
            p.terminate()
            p.wait(5)

    step("7. Receipts: who approved, what ran, what was blocked")
    warden(cfg, "receipts", "list")
    r = warden(cfg, "receipts", "verify")
    expect(r.returncode == 0, "receipts verify")
    first = json.loads((work / "data" / "receipts.jsonl").read_text().splitlines()[0])
    print(f"  receipts signed with: {first['alg']}")
    print(f"\nDemo passed. Files in {work}")


if __name__ == "__main__":
    main()
