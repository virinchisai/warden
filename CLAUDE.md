# Warden — plan

Crypto-agile, verifiable permissions for AI security agents (Claude Security, Codex Security, Claude Code).

Status: **M2 done (CLI: keys, issue, inspect, revoke; config; 68 tests). Awaiting review before M3.**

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
- **Receipt**: `seq`, `ts`, `slip_id`, `issuer`, `agent_id`, request (method, path), `action`, `decision`, `rule`, `reason`, `prev_hash`, `hash`, `alg`, `kid`, `sig`.

Actions are abstract names, not HTTP verbs: `contents:read`, `pulls:read`, `pulls:create`, `pulls:merge`, `issues:write`, etc. The proxy maps method + path to an action with a fixed route table.

## CLI and storage (milestone 2)

- `warden algorithms | key new/list | slip issue/inspect/revoke`. See README.
- Config: `--config`, else `$WARDEN_CONFIG`, else `config/warden.toml`, else defaults. Unknown algorithm fails at load.
- Keys: `keys/<kid>.pub.json` + `keys/<kid>.key` (base64, mode 0600). Issuing uses the issuer's newest key for the configured algorithm, so rotation = change config + `key new`.
- Slips: saved to `data/slips/<id>.json`; token = unpadded base64url of canonical JSON (for `X-Warden-Slip`).
- Revocations: `data/revocations.jsonl`, append-only, unsigned (MVP). A corrupt file fails closed.

## Proxy behaviour (milestone 3)

- Agent sends its slip in a header (`X-Warden-Slip`). The proxy holds the real GitHub token; the agent never sees it.
- Checks per call: signature valid, key known, not expired, not revoked, agent matches, repo in scope, action allowed and not denied.
- For merge, the proxy looks up the PR's base branch upstream before deciding, so "never merge to main" is enforced on the real target.
- Upstream URL is config, so the demo can run against a local GitHub stub with no real token.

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
