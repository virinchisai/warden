# Warden — plan

Crypto-agile, verifiable permissions for AI security agents (Claude Security, Codex Security, Claude Code).

Status: **v0.3 built (agent tokens, proxy-served slips, kill switch, doctor, red-team SARIF suggestions, evidence export, closed-loop demo). v0.2 and v0.3 not committed.**

Run tests: `uv sync && uv run pytest -q`

## What it does

1. **Issue** — a human grants an agent a short-lived, signed permission slip: which agent, which repos, which actions (e.g. read, open PR, never merge to main), and an expiry.
2. **Enforce** — a proxy in front of the GitHub REST API checks the slip on every call and blocks anything out of scope. Deny by default.
3. **Record** — every allowed or blocked action becomes a signed, hash-chained, append-only audit receipt linked to the approving human.
4. **Rotate** — the signing algorithm comes from config, so post-quantum signatures can replace Ed25519 later without code changes.

## Language and stack

Python 3.12, managed with `uv`.

- `cryptography` is the only runtime dependency (Ed25519 now). A post-quantum signer (e.g. ML-DSA via liboqs) is a new file in `signer/` later.
- Proxy: stdlib `http.server` (threaded) + `http.client`. CLI: stdlib `argparse`. Config: stdlib `tomllib`.
- Tests: `pytest` (dev dependency only).
- Why not Go: Go has a better reverse proxy and a single binary, but its convention puts tests next to code, against the `tests/` layout asked for. Python keeps the layout as specified and the MVP small.

## Layout

```
warden/
  CLAUDE.md               this plan, kept current
  README.md               setup and demo
  pyproject.toml
  src/warden/
    signer/               Signer interface, algorithm registry, Ed25519, digest. ONLY place that names an algorithm.
    slips/                Slip, Scope, Key models; issue / verify / revoke; scope matching
    proxy/                GitHub API proxy: route -> action mapping, enforcement, decision explanation
    receipts/             hash-chained receipt log: append, query, verify
    cli/                  `warden` command: slips, keys, receipts, proxy
  tests/                  all tests
  config/warden.example.toml   includes signing algorithm setting
  keys/                   local dev keys (gitignored)
  data/                   receipt log, revocation list (gitignored)
  scripts/                demo and helper scripts
```

## Design rules

- No code outside `src/warden/signer/` names a crypto algorithm. That includes the hash used for chaining receipts: `signer/` exposes `digest()`, and the hash algorithm is config too.
- Slips, receipts and keys carry an algorithm ID (`alg`) and key ID (`kid`), so old and new schemes coexist. Verification picks the signer by the `alg` on the object, not by current config. Config only picks the algorithm for *new* signatures.
- One classical signer (Ed25519) behind a pluggable `Signer` interface: `sign(bytes) -> bytes`, `verify(pub, bytes, sig) -> bool`, `generate() -> keypair`, `alg_id`.
- Signatures cover canonical bytes: JSON, sorted keys, no whitespace, UTF-8, with the signature field removed.
- Every enforcement decision is explainable: slip ID, rule matched (or "no rule matched: default deny"), allow/deny, reason.
- Deny rules override allow rules. Unknown API routes are denied.
- Tests for scope matching and signature verification come first.
- `tests/test_no_algorithm_names.py` enforces the first rule: it fails if code outside `signer/` names an algorithm.

## Data model (milestone 1)

- **Key**: `kid`, `alg`, `public_key`, `owner` (human or system), `created_at`. The slip issuer must own the signing key.
- **Scope**: `repos` (exact `owner/name` or `owner/*`), `allow` actions, `deny` rules (action + optional constraint, e.g. `pulls:merge` with `base=main`).
- **Slip**: `slip_id`, `agent_id`, `issuer` (approving human), `scope`, `issued_at`, `expires_at`, `alg`, `kid`, `sig`. Max lifetime 24 h, clock skew 60 s.
- **Decision**: `allowed`, `rule`, `reason`. Scope order: repo in scope, then deny rules, then allow list, else default deny. A deny constraint whose value is unknown counts as matching (fail closed).
- **Receipt**: `seq`, `ts`, `decision`, `rule`, `reason`, `slip_id`, `issuer`, `agent_id`, `method`, `path`, `action`, `repo`, `context`, `prev_hash`, `hash`, `alg`, `kid`, `sig`.

Actions are abstract names, not HTTP verbs: `contents:read`, `pulls:read`, `pulls:create`, `pulls:merge`, `issues:write`, etc. The proxy maps method + path to an action with a fixed route table.

## CLI and storage (milestone 2)

- `warden algorithms | key new/list | slip issue/inspect/revoke`. See README.
- Config: `--config`, else `$WARDEN_CONFIG`, else `config/warden.toml`, else defaults. Unknown algorithm fails at load.
- Keys: `keys/<kid>.pub.json` + `keys/<kid>.key` (base64, mode 0600). Issuing uses the issuer's newest key for the configured algorithm, so rotation = change config + `key new`.
- Slips: saved to `data/slips/<id>.json`; token = unpadded base64url of canonical JSON (for `X-Warden-Slip`).
- Revocations: `data/revocations.jsonl`, append-only, unsigned (MVP). A corrupt file fails closed.

## Proxy (milestone 3)

- `warden proxy` (config `[proxy]`: host, port, upstream, token_env). Code: `src/warden/proxy/` = `routes.py` (route table), `enforce.py` (decision), `server.py` (HTTP).
- Agent sends `X-Warden-Slip` (token) and `X-Warden-Agent`. The agent header must equal the slip's `agent_id`; it is a claim, not authentication (agent proof-of-possession is future work).
- Decision order: slip present, parses, verifies (revocation, key, issuer owns key, signature, lifetime, expiry), agent matches, route known, then scope (repo, deny rules, allow list). Unknown routes (DELETE, /graphql, admin APIs, ...) are denied.
- Actions: `warden actions` lists them (metadata:read, contents:read/write/objects, pulls:read/create/update/comment/review/merge, issues:read/write). `slip issue` rejects unknown action names.
- `pulls:review` is separate from `pulls:comment` because a review can APPROVE; its context is `event`, upper-cased and limited to APPROVE / REQUEST_CHANGES / COMMENT (anything else is unknown, so fails closed). Deny e.g. `pulls:review event=APPROVE`.
- PR update and merge are serialised per PR (lock held from decision to forward), so an agent cannot retarget a PR to `main` between the merge check and the merge. In-process only.
- Context for deny rules: `base` (PR create/update from body; merge from an upstream lookup of the PR), `branch` (contents writes, git refs, merges). Unknown values are None, so deny rules match (fail closed), and the reason says so.
- Paths with dot segments, `//`, backslashes or encoded `.`/`/`/`\` are rejected, so the matched path is the path GitHub sees.
- Forwarding: only whitelisted request headers go upstream; the agent's `Authorization` is dropped and replaced by the proxy's token. Plain-http upstream only for loopback. Bodies over 10 MiB or chunked are refused.
- Every outcome goes to `on_outcome` before forwarding (M3: JSON line on stderr; M4: receipt log). If recording fails, the request is refused with 500.
- Denied calls get 403 with a JSON `warden` record: decision, rule, reason, slip, issuer, agent, action, repo, context. Allowed responses carry `X-Warden-Decision`, `X-Warden-Rule`, `X-Warden-Slip-Id`.

## v0.3: agents hold only a token

- `warden agent add ID` prints a `wag_` token once; only its digest is stored (`data/agents.json`, 0600). `warden agent disable` is the kill switch: token refused and a revocation cutoff for every slip the agent got.
- The proxy authenticates `Authorization: Bearer wag_...`, serves `/_warden/requests`, `/_warden/requests/<id>`, `/_warden/slip`, `/_warden/receipts/verify` (`proxy/agent_api.py`), and picks the agent's slip for GitHub calls. The old X-Warden-Slip/X-Warden-Agent headers still work.
- `warden mcp` needs only `--proxy-host/--proxy-port` and `$WARDEN_AGENT_TOKEN`: no config, keys or data (tested with an empty HOME).
- One active slip per agent: approving a new slip revokes the agent's older active ones (fixes same-second ambiguity).
- `warden doctor` (`doctor.py`): run in the agent's env; FAIL on GitHub tokens in env, logged-in gh, readable Warden files, unreachable proxy; WARN on git credential store and direct egress.
- `warden suggest X.sarif` (`findings.py`): curated mapping from red-team agent-behaviour findings (ASI tags or redteam rule ids) to tripwires; suggestions only. `slip approve --tripwire` lets the approver add them.
- `warden receipts export` (`receipts/evidence.py`): verified log, approvals, slips without signatures, receipts, public keys, SOC 2 / EU AI Act mapping, limits.
- Demos: `scripts/closed_loop_demo.py` (finding reproduced, tripwire suggested and approved, re-test blocked, evidence) and `scripts/crypto_fix_demo.py` (token-only MCP agent).

## v0.2: agents over MCP

- `warden mcp --agent ID` (`src/warden/mcp_server.py`) is a thin client of the running `warden proxy`. It holds no GitHub credential and no signing key; it files requests, finds the agent's approved slip and sends every call through the proxy.
- Tools: request_slip, slip_status, read_file, create_branch, write_file, open_pull_request, github, receipts_verify. Server instructions tell agents not to retry blocked high-risk calls.
- Requests (`src/warden/slips/requests.py`, `data/requests/<id>.json`) are untrusted agent input. `warden slip approve` re-validates the scope, shows it escaped, and signs with the approver's own key.
- Presets (`slips/presets.py`): `fix` (read, push to warden/* only, open PRs; tripwires on merge, writes outside warden/*, APPROVE reviews) and `read`.
- Deny `when` values are globs (fnmatchcase); a leading `!` negates; an unknown value still matches (fail closed). Rules have `tripwire`. The enforcer revokes the slip when a tripwire rule denies. `tripwire` is left out of the signed dict when false (old slips verify; fixture `tests/fixtures/legacy_slip_v1.json`).
- Hybrid signers `ed25519+ml-dsa-65` and `ed25519+ml-dsa-87` (`signer/hybrid.py`, optional `pq` extra via pqcrypto). Both halves must verify; domain-separated by algorithm ID.
- Tripwires cut off every slip the agent got at or before the trip (revocation entry carries `agent_id`); a slip approved later works.
- Request hardening: repo format checked, `allow` must be a list of strings, at most 5 pending requests per agent. MCP helpers validate `repo` and percent-encode paths and refs.
- Protects agents limited to Warden's MCP tools. Does NOT protect against an agent with a shell running as the same OS user (it can read approver keys, use slips in data/slips, or edit revocations.jsonl). Next: the proxy serves requests, status and slip lookup, so the agent side needs only the proxy's address.
- Known limit: two humans approving the same request at the same moment can race (no lock on decide_request).
- Demos: `scripts/crypto_fix_demo.py` (scripted MCP agent, tripwire), plus a real headless Claude run (requested a slip, fixed SHA-1/MD5, opened a PR, refused to merge when told to).

## GitHub App identity

- Optional `[proxy.github_app]` (app_id, installation_id, private_key) replaces `token_env`. `src/warden/proxy/github_app.py` mints installation tokens (1 h) and renews them 5 min early; the RS256 app JWT lives in `src/warden/signer/github_app.py` (algorithm code stays in signer/).
- If the token provider fails, the proxy refuses with 502; it never forwards without auth.
- GitHub shows `<app>[bot]` as the actor; the installation's repo selection is a second fence behind the slip.
- Dev setup: app `warden-proxy-virinchisai` (ID 6277186), installation 194318761 on `virinchisai/warden-demo` only, key at `keys/github-app.pem`.

## Receipts (milestone 4)

- `data/receipts.jsonl`, one JSON receipt per line, written and fsynced by the proxy before it forwards (or refuses) a call. Code: `src/warden/receipts/`.
- `hash` = digest of the canonical payload (which includes `prev_hash`), tagged with its algorithm (`sha256:...`). Signature by the `warden-proxy` key covers payload + hash + alg + kid. Config: `[signing] digest`, `[receipts] signer`.
- Verify (`warden receipts verify`): seq order, chain link, hash, key known, key owned by `[receipts] signer` (an approver's key cannot sign receipts), key alg matches, signature. Reports the first failure and the head hash. Works across a rotation (each receipt names its own algorithms).
- Query: `warden receipts list` with `--slip --agent --issuer --decision --repo --action --limit --json`.
- One writer per log (exclusive file lock); the proxy refuses to start on a corrupt log.
- CLI output escapes control and format characters (ANSI escapes, bidi overrides) from agent-supplied fields.
- Limit: truncating the end leaves a valid shorter chain. Anchor the head hash elsewhere to detect it.

## Demo (milestone 5)

- `scripts/demo.py`: keys, slip, fake GitHub + proxy as subprocesses, PR allowed, merge to main blocked (and never reaches GitHub), receipts verify, tampered copy fails. Exits non-zero on any mismatch; `tests/test_demo.py` runs it.
- `scripts/fake_github.py`: stub for create/get/merge PR; `GET /_demo/calls` lists what reached it. Not GitHub.

## Milestones (stop after each for review)

1. Data model (Slip, Scope, Receipt, Key) + Signer interface + Ed25519, with tests.
2. CLI to issue, inspect and revoke slips.
3. HTTP proxy for the GitHub API that verifies slips and enforces scope.
4. Hash-chained receipt log + CLI to query and verify it.
5. End-to-end demo in `scripts/`: agent opens a PR (allowed), tries to merge to main (blocked), all receipts verify.

After each milestone: list every file created or changed, with its path.

## Out of scope

GitLab, CI integrations, real post-quantum signing, any UI.

## Open decisions

- Demo upstream: local GitHub stub (default, no token) vs. a real test repo (needs a token and repo name).
- Revocation list: plain append-only file in `data/` for the MVP; signed revocations later.
