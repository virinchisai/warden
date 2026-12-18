# Proposal: Warden for agents: signed, post-quantum-ready permission slips that AI agents request and use through MCP

**Problem.** AI security agents (Claude Security, Codex Security, Claude Code) need write access to repositories to ship fixes. Today they get broad personal tokens. Code they scan can carry prompt injection that makes them merge, push to `main` or touch other repos. Nobody can later prove which human allowed which action. And every signature in that chain is classical, so it is due for replacement.
**Users.** Security and platform engineers who run coding agents on real repos, and the agents themselves.

**Product.** Warden becomes an MCP server that agents discover and call. An agent asks for a scoped, short-lived **permission slip**. A human approves it with one command. The agent then makes every GitHub call through Warden's MCP tools. Warden enforces the slip with deny-by-default rules that understand GitHub (for example, a merge rule checks the PR's real base branch). Every allowed or blocked call becomes a signed, hash-chained **receipt** naming the approving human. Signatures are crypto-agile, with a hybrid post-quantum option.

| a16z Big Ideas 2027 theme | Feature in the first release |
|---|---|
| Upgradable cryptography ([Abraham & Thaler](https://a16z.com/newsletter/big-ideas-2027-part-2/)) | New `ed25519+ml-dsa-65` hybrid signer, selected by config, for the artifacts that last: approver keys and receipts, which are audit evidence kept for years. Slips live for minutes, so post-quantum matters little there. Every record carries its algorithm and key ID, so old and new keys coexist ([NIST CSWP 39](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.39.pdf)). |
| Verifiable permissions for agents ([Crowley](https://a16z.com/newsletter/big-ideas-2027-part-1/)) | Slips anyone can verify offline: who authorized, what scope, until when, revoked or not. They work across organizations with only the issuer's public key. |
| Security built for AI agents ([Colby](https://a16z.com/newsletter/big-ideas-2027-part-2/); [Gleason](https://a16z.com/newsletter/big-ideas-2027-part-2/)) | Deny-by-default enforcement at the tool-call boundary. Warden holds the only GitHub credential (its GitHub App), so the agent has no other route to GitHub. New **tripwire**: a blocked action that the slip marks high-risk (merge to `main`, approving a review) revokes the slip. Other denials only block. The human recovers by approving a new slip. |
| AI that secures our software ([Boneh & Abraham](https://a16z.com/newsletter/big-ideas-2027-part-2/)) | A preset `fix` lane for security agents: read code, push to `warden/*` branches, open a PR, never merge. Every AI-made fix carries a receipt tying it to a human approver. |
| Factories built for machines (Bitsky, "machine ergonomics") | **Dropped.** It is about physical factories and robots; a software mapping would be forced. |
| Care that doubles as research (Yoo) | **Dropped.** Healthcare evidence loops have no honest fit here. |
| Bringing the offline world online (Saleh) | **Dropped for now.** Agents using phone, text and email for local businesses would need the same slips on new channels. That is a later adapter, not part of this release. |

**Already out there** (checked): [protect-mcp](https://github.com/scopeblind) (per-tool policy, Ed25519 receipts, approvals), [Agent Receipts](https://dev.to/ojongerius/every-mcp-tool-call-my-ai-makes-now-gets-a-signed-receipt-2adc), [Enkrypt MCP Gateway](https://www.enkryptai.com/product/mcp-gateway), and IETF drafts ([attenuating agent tokens](https://datatracker.ietf.org/doc/html/draft-niyikiza-oauth-attenuating-agent-tokens-00), [AAP](https://www.ietf.org/archive/id/draft-aap-oauth-profile-01.html), [GAP](https://www.ietf.org/archive/id/draft-shovan-gap-01.txt), [signed receipts](https://www.ietf.org/archive/id/draft-farley-acta-signed-receipts-01.html), [AI agent auth](https://www.ietf.org/archive/id/draft-klrc-aiagent-auth-03.txt)). Research: [AIP verifiable delegation](https://arxiv.org/pdf/2603.24775), [authorization architectures for tool-using agents](https://arxiv.org/pdf/2609.15906). None I found combines all three of: (1) human-signed delegation that can be verified offline, (2) GitHub-aware enforcement that fails closed, and (3) post-quantum-ready signatures that change by config. The existing gateways police tool names, not repository semantics such as merge targets or branch writes.

**Why not just branch protection?** Branch protection and rulesets are per repo, static, and apply to every identity. A slip is per agent and per task, and expires in minutes. It covers actions that rulesets can't, such as approving reviews, editing issues and work across repos. Each call also yields a receipt that names the approver. Use both: rulesets as the floor, slips as the task-level grant.

**Hard to copy.** The value is in details that took security fixes to get right:
- the merge check uses the PR's real base branch;
- PR updates and merges are locked per PR, so an agent can't switch the target between check and merge;
- percent-encoded paths are refused;
- receipts must be signed by the proxy's own key;
- verification follows each record's own algorithm across rotations.

All of this is covered by 162 tests. The code is open source, so the edge is correctness and speed of execution. That edge erodes unless we keep shipping.

**How agents find and call it.**
- **MCP server:** `warden mcp` over stdio, with tools `request_slip`, `slip_status`, `github` and `receipts_verify`. Each tool returns a machine-readable reason when it blocks.
- **Guidance files:** `AGENTS.md` and `llms.txt` at the repo root tell agents to use it.
- **CLI and Python package** stay available.
- **Later:** listings in the MCP registry and the Claude plugin marketplace, after your OK.

**Reach and adoption.**
- Open source, MIT license.
- One-command install: `uvx --from git+https://github.com/virinchisai/warden warden mcp`. The repo is private today, so this needs your OK to make it public.
- A copy-paste MCP config for Claude Code and Codex.
- The existing demo, live against a real GitHub repo.
- A short write-up on the tripwire and the post-quantum receipts.

**Smallest first release (v0.2).**
1. `warden mcp` (stdio), reusing the current enforcer and receipt log.
2. Slip requests through MCP, approved by a human with `warden slip approve`.
3. The hybrid Ed25519 + ML-DSA-65 signer.
4. The tripwire auto-revoke.
5. `AGENTS.md`, `llms.txt` and the quick-start.
6. Tests, plus a demo where an agent connected over MCP opens a PR, gets blocked on merge and loses its slip. The demo also shows that a direct GitHub call fails, because the agent holds no token.

**Biggest risk:** an agent that keeps any other GitHub credential bypasses Warden, and its receipts would then give false assurance. The mitigation is a deployment rule plus a demo check: the agent's environment has no GitHub token, and only Warden's app can reach the repo.
**Approver binding:** `warden slip approve` signs with the approver's own private key, so the receipt's link to a human is cryptographic. Offline verifiers rely on short slip lifetimes plus the issuer's revocation list.

**Defaults:**
- Python, extending the current code.
- The official `mcp` Python SDK.
- Local tests only. No cloud resources unless a test needs them.
- ML-DSA comes from `cryptography` when its OpenSSL supports it. The local copy (OpenSSL 3.3.1) does not, so the fallback is a vetted FIPS 204 package, chosen during the build.
- If no vetted ML-DSA package works, the hybrid signer moves to v0.3. Agility is already shipped.
