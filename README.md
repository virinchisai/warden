# 🛡️ Warden

**Permission slips for AI agents.** An agent asks for exactly the access it needs, a human signs off, and Warden makes sure the agent can't do anything else on GitHub. It keeps a tamper-proof record of everything the agent tried.

[Why](#-why-warden) · [How it works](#-how-it-works) · [Try it](#-try-it-in-one-command) · [Key ideas](#-key-ideas) · [Use it with your agent](#-use-it-with-your-agent) · [Security model](#-what-it-protects-against) · [Reference](#-reference)

---

## 🤔 Why Warden?

AI coding and security agents (Claude Code, Codex and others) are now trusted to change real code. Today that usually means:

| Today | With Warden |
|---|---|
| The agent gets a broad, long-lived GitHub token | The agent gets **no GitHub token at all**, only a Warden token |
| Text hidden in the code it reads can make it merge to `main` or touch other repos | Every call is checked against a **slip a human signed**. Anything not on it is blocked |
| Nobody can prove later who allowed what | Every call, allowed or blocked, gets a **signed, tamper-evident receipt** naming the human who approved it |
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

Warden sits between the agent and GitHub, and it holds the only GitHub credential. The agent can't go around it, because it has nothing to go around it with.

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
    H->>W: warden slip approve (signs with own key)
    A->>W: write fix to warden/fix-weak-hashes
    W->>G: allowed, forwarded with Warden's credential
    A->>W: open pull request
    W->>G: allowed
    A->>W: merge the PR itself
    W-->>A: ⛔ blocked: tripwire, all its slips revoked
    Note over W: every step above is a signed receipt
```

---

## 🚀 Try it in one command

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/). Everything runs on your machine against a fake GitHub, so there's no token, account or network to set up.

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
| Create a branch named `warden/...` and commit to it | ✅ allowed |
| Open a pull request | ✅ allowed |
| Write to `main` or any branch outside `warden/*` | ⛔ blocked + tripwire |
| Merge a pull request | ⛔ blocked + tripwire |
| Approve a pull request review | ⛔ blocked + tripwire |
| Anything else (delete, admin, other repos, GraphQL) | ⛔ blocked by default |

</details>

---

## 🔌 Use it with your agent

<details>
<summary><b>1. On the Warden host</b> (a separate OS user or machine from the agent)</summary>

```bash
uv sync --extra pq
uv run warden key new --owner you@example.com     # your approver key
uv run warden key new --owner warden-proxy        # signs the receipts
uv run warden agent add claude-code               # prints the agent's token, once
uv run warden proxy                               # holds the only GitHub credential
```

Give the proxy a GitHub credential: a GitHub App (recommended, set it under `[proxy.github_app]` in `config/warden.example.toml`) or `$GITHUB_TOKEN`.

</details>

<details>
<summary><b>2. Where the agent runs</b> (it needs only the proxy's address and its token)</summary>

```bash
export WARDEN_AGENT_TOKEN=wag_...                 # from `warden agent add`
warden doctor --no-default-paths                  # finds ways around Warden; fix every FAIL
claude mcp add --scope project warden -e WARDEN_AGENT_TOKEN=$WARDEN_AGENT_TOKEN -- warden mcp --proxy-host <warden-host>
```

The agent now has these tools:
- `request_slip`, `slip_status`
- `read_file`, `create_branch`, `write_file`, `open_pull_request`
- `github`, for any other REST call
- `receipts_verify`

[AGENTS.md](AGENTS.md) tells agents how to use them, and [llms.txt](llms.txt) is a short summary agents can fetch.

</details>

<details>
<summary><b>3. Approving, watching and stopping</b> (on the Warden host)</summary>

```bash
uv run warden slip requests                                   # what agents are asking for
uv run warden slip approve <request_id> --issuer you@example.com
uv run warden suggest redteam-results.sarif                   # optional: tripwires from red-team findings
uv run warden slip approve <request_id> --issuer you@example.com --tripwire 'pulls:merge'
uv run warden receipts list --decision deny                   # what was blocked
uv run warden agent disable claude-code --by you@example.com  # kill switch
uv run warden receipts export --out evidence.json             # evidence bundle for auditors
```

Approving a new slip for an agent replaces its old one, so each agent has exactly one active slip.

</details>

---

## 🔒 What it protects against

| ✅ Protected | ⚠️ Not protected |
|---|---|
| An agent that holds only its Warden token, even one hijacked by prompt injection: it can do only what its slip allows | An agent running as the **same OS user** as Warden: it could read the approver's keys |
| Merging, writing to `main`, approving reviews: blocked, and the agent loses its access | Work done with a credential Warden never sees |
| Edited, deleted or reordered receipts: verification fails | Receipts cut off the **end** of the log. Keep a copy of `log.head` from `receipts export` elsewhere |
| Warden itself down: calls fail closed, nothing goes through unrecorded | |

<details>
<summary><b>How to deploy it safely</b></summary>

- Run the proxy, keys and `data/` as a **different OS user** (or on another machine) from the agent.
- Run `warden doctor` in the agent's environment. It fails if:
  - a GitHub token is in the environment;
  - `gh` is logged in;
  - the agent can read Warden's files;
  - the proxy is unreachable.
- Block the agent's direct network access to `api.github.com` for full control. Without a credential, direct access allows only public reads.

</details>

---

## 📚 Reference

<details>
<summary><b>Setup and tests</b></summary>

```bash
uv sync --extra pq        # the pq extra adds the hybrid post-quantum signers
cp config/warden.example.toml config/warden.toml
uv run pytest -q
```

`keys/` and `data/` are created on first use and are gitignored. Config is read from `--config`, then `$WARDEN_CONFIG`, then `config/warden.toml`.

</details>

<details>
<summary><b>All commands</b></summary>

```bash
uv run warden algorithms                 # signing algorithms available
uv run warden actions                    # actions a slip can allow or deny
uv run warden key new --owner <who>      # approver or proxy key
uv run warden key list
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
```

</details>

<details>
<summary><b>Calling the proxy directly (without MCP)</b></summary>

```bash
curl -X POST http://127.0.0.1:8787/repos/acme/api/pulls \
  -H "Authorization: Bearer $WARDEN_AGENT_TOKEN" \
  -d '{"title":"Fix","head":"warden/fix","base":"main"}'
```

Blocked calls return 403 with a JSON `warden` object naming the slip, the rule and the reason. Agent endpoints live under `/_warden/` (`requests`, `slip`, `receipts/verify`).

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
2. Run `warden key new --owner <approver>` for each approver.
3. Run `warden key new --owner warden-proxy` for receipts, then restart the proxy.
4. Issue new slips. Old slips and receipts keep verifying with the algorithm recorded on each one.

</details>

<details>
<summary><b>FAQ</b></summary>

**Why not just use branch protection?**
Branch protection is per repo, fixed, and applies to everyone. A slip is per agent and per task, and expires in minutes. It also covers things rulesets can't, such as approving reviews and work across repos, and it records who approved each action. Use both.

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
