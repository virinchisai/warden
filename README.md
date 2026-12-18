# 🛡️ Warden

**Permission slips for AI agents on GitHub.** Authorize one agent to prepare a fix on a limited branch and leave merging to a human. Warden checks GitHub REST calls against signed, short-lived permissions, blocks prohibited actions and records decisions and upstream results in a tamper-evident log.

[![Warden demo showing an approved fix, an open pull request, a blocked merge, revoked access and offline verification of 14 signed receipts](docs/media/warden-demo.gif)](docs/media/warden-demo.mp4)

**[Watch the 36-second walkthrough (MP4)](docs/media/warden-demo.mp4)** · [Run it locally](#three-minute-evaluation)

The demo uses simulated GitHub data. The agent opens a pull request, Warden blocks its merge, and the next read fails because the slip has been revoked.

[Why](#-why-warden) · [How it works](#-how-it-works) · [Try it](#-try-it-in-one-command) · [Key ideas](#-key-ideas) · [Use it with your agent](#-use-it-with-your-agent) · [Security model](#-what-it-protects-against) · [Reference](#-reference)

---

## 🤔 Why Warden?

AI coding and security agents (Claude Code, Codex and others) are now trusted to change real code. Today that usually means:

| Today | With Warden |
|---|---|
| The agent gets a broad, long-lived GitHub token | The agent gets **no GitHub token at all**, only a Warden token |
| Text hidden in the code it reads can make it merge to `main` or touch other repos | Every call is checked against a **slip a human signed**. Anything not on it is blocked |
| Investigators need to know who approved a change and whether it happened | Signed receipts link policy decisions to the approving slip and record the GitHub response when available |
| Leaked or forgotten tokens work for years | Slips expire in minutes, and one command cuts an agent off |

---

## 🔍 How it works

```mermaid
flowchart LR
    A["🤖 AI agent<br/>holds only a Warden token"] -- "1. asks for a slip" --> W
    H["🧑 Human approver"] -- "2. reviews and signs it<br/>with their own key" --> W
    A -- "3. every GitHub call" --> W["🛡️ Warden proxy<br/>checks the slip"]
    W -- "allowed ✅" --> G[("GitHub")]
    W -. "blocked ⛔" .-> A
    W -- "4. signed receipt<br/>for every call" --> R[("🧾 Receipt log")]
```

Warden sits between the agent and GitHub. Keep the GitHub App and receipt keys on the isolated proxy, human signing keys on separate workstations, and direct GitHub credentials away from agents. The [deployment guide](docs/deployment.md) describes the isolation Warden depends on.

### One request, start to finish

```mermaid
sequenceDiagram
    autonumber
    participant A as 🤖 Agent
    participant W as 🛡️ Warden
    participant H as 🧑 Human
    participant G as GitHub
    A->>W: request_slip(repo, preset "fix", reason)
    W-->>A: pending, ask a human
    H->>W: Review and sign the request
    A->>W: write fix to warden/fix-weak-hashes
    W->>G: allowed, forwarded with Warden's credential
    A->>W: open pull request
    W->>G: allowed
    A->>W: merge the PR itself
    W-->>A: ⛔ blocked: tripwire, all its slips revoked
    Note over W: Signed decisions and linked GitHub results
```

---

## 🚀 Try it in one command

### Three-minute evaluation

Use Python 3.12+ and [uv](https://docs.astral.sh/uv/). The first run may download dependencies. The walkthrough uses a real MCP client, a scripted approval and a simulated GitHub server on loopback. It needs no GitHub account or API credentials.

```bash
uv run --locked --extra pq python scripts/pilot_demo.py
```

Expect these milestones and the location of a new report under `data/pilot-*/`.

```text
1  Approve a fix for acme/api using a temporary approver key.
2  Pull request opened on the simulated repository (HTTP 201).
3  Merge blocked. Warden revoked the slip and refused the next read.
4  Verified 14 signed receipts offline.
```

Open the printed `index.html` and expand each decision. Look for the successful PR response, the blocked merge and the refusal of the next read. The script removes the temporary signing keys before checking the exported evidence. From the output directory you can repeat that check with the installed CLI.

```bash
warden receipts verify-bundle evidence.json --checkpoint checkpoint.json
```

To use the same output paths as the video, run `uv run --locked --extra pq python scripts/pilot_demo.py --out demo` from the checkout. Pick a new directory each time. The script preserves existing directories.

The demo keeps both files together for convenience. In production, retain the checkpoint through an independent, trusted channel. See [audit and recovery instructions](docs/deployment.md#5-checkpoint-back-up-and-recover).

### Detailed walkthroughs

```bash
uv run --extra pq python scripts/crypto_fix_demo.py
```

<details>
<summary><b>What you'll see</b> (click to expand)</summary>

1. An AI agent, connected over MCP and holding only a Warden token, asks for a **fix** slip. A human approves it.
2. The agent finds weak hashing (SHA-1, MD5) in `app/hashing.py`.
3. It pushes a SHA-256 fix to its own `warden/...` branch and opens a pull request ✅
4. It tries to merge its own PR. **The tripwire fires**: the merge is blocked and the agent's slips are revoked ⛔
5. Its next call is refused. A direct GitHub call without Warden fails too, because the agent has no token.
6. All receipts verify, signed with a hybrid **post-quantum** signature (Ed25519 + ML-DSA).

</details>

```bash
uv run --extra pq python scripts/closed_loop_demo.py
```

<details>
<summary><b>What you'll see</b>: a red-team finding, turned into protection, with proof</summary>

1. **The attack works.** With a broad slip, an agent obeys an instruction hidden in a PR description and merges its own PR. This is the red-team finding in [`examples/redteam-findings.sarif`](examples/redteam-findings.sarif).
2. `warden suggest` reads the finding and proposes a **tripwire** on merging.
3. A human approves the agent's next request with that tripwire added.
4. **The same attack fails.** The merge is blocked, the agent is cut off and nothing reaches GitHub.
5. `warden receipts export` writes an **evidence bundle**: before and after, signed and verified.

</details>

---

## 💡 Key ideas

| Idea | In one line |
|---|---|
| **Slip** | A short-lived permission a human signs: which agent, which repos, which actions, what is forbidden, and until when |
| **Preset** | A ready-made slip shape. `fix` lets the agent read, push to `warden/*` branches and open PRs, but never merge. `read` is read-only |
| **Tripwire** | A forbidden action so risky that trying it revokes every slip the agent holds |
| **Receipt** | A signed, hash-chained record of each call: who, what, allowed or blocked, which rule, and which human approved |
| **Agent token** | The only secret an agent holds. It proves who the agent is; Warden picks its slip |
| **Kill switch** | `warden agent disable <id>`: the token stops working and all its slips are revoked |
| **Crypto-agile** | The signing algorithm is a config setting. Hybrid post-quantum signers are built in |

<details>
<summary><b>What does the <code>fix</code> preset allow and block?</b></summary>

| Action | Result |
|---|---|
| Read code, branches, PRs | ✅ allowed |
| Create a `warden/...` branch from the configured source head | ✅ allowed |
| Update a file on `warden/*` through the Contents API | ✅ allowed |
| Write `.github/`, publish an opaque commit or move a ref | ⛔ blocked |
| Create a tag | ⛔ denied without revoking the slip |
| Open a pull request from a local `warden/*` branch | ✅ allowed |
| Write to `main` or any branch outside `warden/*` | ⛔ blocked + tripwire |
| Merge a pull request | ⛔ blocked + tripwire |
| Approve a pull request review | ⛔ blocked + tripwire |
| Anything else (delete, admin, other repos, GraphQL) | ⛔ blocked by default |

</details>

---

## 🔌 Use it with your agent

**For a team**, use the [single-host deployment guide](docs/deployment.md), [systemd unit](deploy/warden.service), [Nginx endpoint](deploy/warden.nginx.conf) and [production configuration](deploy/warden.toml). The reference setup requires hardware-backed approval from a separate workstation. It starts read-only until each repository's CI has been reviewed. Complete the [release checks](docs/deployment.md#7-release-checks) on your target infrastructure.

**Upgrading to 0.4.0** requires [fresh state and new approvals](docs/deployment.md#6-upgrade-from-an-unsigned-installation). The proxy rejects unsigned agent or revocation records and raw slip headers. Plan the cutover before starting the new binary.

**Remote agents require HTTPS.** Warden allows plain HTTP only on loopback (`localhost`, `127.0.0.1`, or `::1`). The local demos work unchanged. If you used remote HTTP, configure the proxy certificate and the agent's trust settings together before reconnecting. The client never falls back to HTTP after a TLS failure.

<details>
<summary><b>1. Local evaluation on the Warden host</b> (a separate OS user or machine from the agent)</summary>

```bash
uv sync --locked --extra pq
# For a fresh checkout only. Preserve any existing configuration.
cp -n config/warden.example.toml config/warden.toml
# Edit [slips] approvers to include your exact issuer, for example you@example.com.
uv run warden key new --owner you@example.com     # your approver key
uv run warden key new --owner warden-proxy        # signs the receipts
uv run warden agent add claude-code               # prints the agent's token, once
```

Give the proxy a GitHub App credential through `[proxy.github_app]` in [the example config](config/warden.example.toml). For isolated development you can set `GITHUB_TOKEN` on the proxy host. A static token carries its original permissions. Only App mode narrows credentials per request.

For a local agent under a separate OS user, start the proxy with `uv run warden proxy`. It listens on `127.0.0.1:8787` by default.

For remote agents, use a private interface address and a certificate for the DNS name agents will use. In this example, `warden.example.com` resolves to `10.0.0.5` and appears in the certificate's subject alternative names.

```bash
uv run warden proxy --host 10.0.0.5 --port 8787 \
  --tls-cert /etc/warden/fullchain.pem --tls-key /etc/warden/server.key
```

Supply a PEM certificate chain and its matching unencrypted PEM private key. Restrict the key to the proxy service account. The proxy refuses to start on a non-loopback address without both files. Restart the proxy after replacing them. These files are separate from the GitHub App and receipt signing keys.

</details>

<details>
<summary><b>2. Where the agent runs</b></summary>

Set `WARDEN_AGENT_TOKEN` in the agent's environment using the token from step 1. The single quotes below keep the [environment variable reference](https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcpjson) in the project config so the token stays out of the file.

For a proxy on another machine with a private certificate authority (CA), give the agent the **public CA bundle**. Use the same hostname, port and trust settings for `doctor` and `mcp`. Pass a bare hostname or IP address to `--proxy-host`.

```bash
warden doctor --no-default-paths --proxy-host warden.example.com --ca-file /etc/warden/ca.pem
claude mcp add --env 'WARDEN_AGENT_TOKEN=${WARDEN_AGENT_TOKEN}' --scope project --transport stdio warden -- \
  warden mcp --proxy-host warden.example.com --ca-file /etc/warden/ca.pem
```

Look for `proxy TLS: verified warden.example.com:8787` and resolve any `FAIL` results before connecting. The TLS probe checks the certificate chain and hostname without sending your agent token. To check agent authentication, call `slip_status` through MCP. A new agent should report `none`.

- **System trust** — Omit `--ca-file` from both commands when the system already trusts the issuer. On a certificate error, check the hostname, expiry, chain and CA bundle.
- **Same machine** — For the default local HTTP proxy, omit `--proxy-host` and `--ca-file`. Pass `--keys-dir` and `--data-dir` to `doctor` instead of `--no-default-paths` to check the proxy's actual directories. For HTTPS on loopback, pass `--tls` or `--ca-file` to both clients.
- **Custom port** — Pass `--proxy-port` to both clients if the proxy uses a port other than 8787.

The agent now has these tools:
- `request_slip`, `slip_status`
- `read_file`, `create_branch`, `write_file`, `open_pull_request`
- `github`, for any other REST call
- `receipts_verify`

[AGENTS.md](AGENTS.md) tells agents how to use them, and [llms.txt](llms.txt) is a short summary agents can fetch.

</details>

<details>
<summary><b>3. Local approval, monitoring and revocation</b> (on the Warden host)</summary>

```bash
uv run warden slip requests                                   # what agents are asking for
uv run warden slip approve <request_id> --issuer you@example.com
uv run warden suggest redteam-results.sarif                   # optional: tripwires from red-team findings
uv run warden slip approve <request_id> --issuer you@example.com --tripwire 'pulls:merge'
uv run warden receipts list --decision deny                   # what was blocked
uv run warden agent disable claude-code --by you@example.com  # kill switch
uv run warden receipts export --out evidence.json             # evidence bundle for auditors
```

A new approval replaces the previous active slip. Production uses [export, sign and import](docs/deployment.md#approve-a-request). An administrator enrolls only a public key and the approver verifies the request on their own workstation.

For additional file restrictions, a local approver can add `--tripwire 'contents:write path=!src/**'` and `--tripwire 'contents:objects path=!src/**'`. Each tree entry is checked. A missing path matches a deny rule. Git tree creation cannot publish an arbitrary commit through Warden. Use the Contents API for file changes.

</details>

---

## 🔒 What it protects against

| ✅ Protected | ⚠️ Not protected |
|---|---|
| An agent that holds only its Warden token, even one hijacked by prompt injection: it can do only what its slip allows | An agent running as the **same OS user** as Warden: it could read the approver's keys |
| Under `fix`, merging, writing to `main` or approving a review revokes access | Work done with a credential Warden never sees |
| Writes to `.github/` and unknown file paths are denied | Agent-controlled code can run in existing CI. [Isolate CI and protect secrets](docs/deployment.md#review-ci-before-enabling-writes) |
| Authenticated agent and revocation files detect changes and rollback relative to protected tags | An administrator who controls the service or both state locations |
| Verification detects changes inside the chain. A trusted checkpoint detects removal through its recorded head | Removal of newer receipts after the last independent checkpoint |
| Warden itself down: calls fail closed, nothing goes through unrecorded | |

<details>
<summary><b>How to deploy it safely</b></summary>

- Run the proxy, service keys, `data/` and sibling integrity directory as a **different OS user** (or on another machine) from the agent.
- Run `warden doctor` in the agent's environment. It fails if:
  - a GitHub token is in the environment;
  - `gh` is logged in;
  - the agent can read Warden's files;
  - the proxy is unreachable or its TLS certificate fails verification.
- Block the agent's direct network access to `api.github.com` for full control. Without a credential, direct access allows only public reads.

</details>

---

## 📚 Reference

<details>
<summary><b>Setup and tests</b></summary>

```bash
uv sync --extra pq        # the pq extra adds the hybrid post-quantum signers
cp config/warden.example.toml config/warden.toml
uv run --locked --extra pq pytest -q
uvx ruff@0.12.12 check .
```

`keys/`, `data/` and `.data.warden-integrity/` are created on first use and ignored by Git. Protect the integrity directory separately from data. Config is read from `--config`, then `$WARDEN_CONFIG`, then `config/warden.toml`.

</details>

<details>
<summary><b>All commands</b></summary>

```bash
uv run warden algorithms                 # signing algorithms available
uv run warden actions                    # actions a slip can allow or deny
uv run warden key new --owner <who>      # approver or proxy key
uv run warden key list
uv run warden key enroll --owner <who> --public-key <file.pub>
uv run warden slip export-request <id> --out request.json
uv run warden slip sign request.json --issuer <who> --ssh-key <key> --out approval.json
uv run warden slip import approval.json
uv run warden agent add|list|disable|enable <id>
uv run warden slip requests | approve | deny
uv run warden slip issue --issuer you@example.com --agent claude-code --repo acme/api --preset fix
uv run warden slip inspect <token | file | ->          # exit 0 valid, 1 invalid
uv run warden slip revoke <slip_id> --by you@example.com
uv run warden suggest findings.sarif                   # tripwires from red-team findings (SARIF 2.1)
uv run warden proxy                                    # the GitHub API proxy
uv run warden mcp --proxy-host <host>                  # the agent's MCP server (needs $WARDEN_AGENT_TOKEN)
uv run warden doctor                                   # run where the agent runs
uv run warden receipts list | verify | export
uv run warden receipts list --decision result --json
uv run warden receipts export --out evidence.json --checkpoint-out checkpoint.json
uv run warden receipts verify --checkpoint checkpoint.json
uv run warden receipts verify-bundle evidence.json --checkpoint checkpoint.json
```

</details>

<details>
<summary><b>Calling the proxy directly (without MCP)</b></summary>

For a remote proxy, use HTTPS and the same CA bundle as the agent. Omit `--cacert` for a system-trusted issuer.

```bash
curl --cacert /etc/warden/ca.pem https://warden.example.com:8787/_warden/slip \
  -H "Authorization: Bearer $WARDEN_AGENT_TOKEN"
```

For a local HTTP proxy, a request to open a pull request looks like this.

```bash
curl -X POST http://127.0.0.1:8787/repos/acme/api/pulls \
  -H "Authorization: Bearer $WARDEN_AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"Fix","head":"warden/fix","base":"main"}'
```

Authentication failures, including requests with legacy `X-Warden-Slip` or `X-Warden-Agent` headers, return 401. Policy denials return 403 with a JSON `warden` object naming the slip, the rule and the reason. Agent endpoints live under `/_warden/` (`requests`, `slip`, `receipts/verify`).

</details>

<details>
<summary><b>More demos, including live against real GitHub</b></summary>

```bash
uv run python scripts/demo.py           # basic: PR allowed, merge to main blocked, receipts verify
```

Against a real, throwaway GitHub repo with a branch that differs from `main`:

```bash
GITHUB_TOKEN=... uv run python scripts/demo.py --live OWNER/REPO --head BRANCH --workdir data/demo-live
uv run python scripts/demo.py --live OWNER/REPO --head BRANCH \
  --app-id APP_ID --installation-id INSTALLATION_ID --app-key keys/github-app.pem   # as a GitHub App
```

</details>

<details>
<summary><b>Rotating the signing algorithm (e.g. to post-quantum)</b></summary>

1. Set `[signing] algorithm` in the config, for example to `ed25519+ml-dsa-65` or `ed25519+ml-dsa-87`.
2. In local mode, run `warden key new --owner <approver>` for each approver. Detached OpenSSH enrollment is independent of the receipt algorithm.
3. Run `warden key new --owner warden-proxy` for receipts, then restart the proxy.
4. Issue new slips. Old slips and receipts keep verifying with the algorithm recorded on each one.

</details>

<details>
<summary><b>FAQ</b></summary>

**Why not just use branch protection?**
Use GitHub rulesets to enforce required reviews. A Warden slip limits an individual agent to a particular task, repository and lifetime. Its signed receipts show which human authorized the task and what reached GitHub.

**What happens if an agent is hijacked by a prompt injection?**
It can still only do what its slip allows. If it tries a tripwire action, such as merging, it loses access immediately and the attempt is recorded.

**Does the agent ever see the GitHub credential?**
No. Only the Warden proxy holds it. The agent holds a Warden token, which is useless without Warden.

**What if Warden goes down?**
Agent calls fail. Warden never forwards a call it hasn't checked and recorded.

</details>

---

## 📄 License

[MIT](LICENSE) © 2026 Virinchi Sai. You keep the copyright. Others may use, change and share Warden, including commercially, as long as they keep the copyright notice.
