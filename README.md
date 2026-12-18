# Warden

Short-lived, signed permission slips for AI security agents, enforced by a proxy
in front of the GitHub API, with a signed, hash-chained audit log. The signing
algorithm is a config setting, so it can move to post-quantum without code changes.

Status: MVP complete (milestones 1–5): data model, signer, CLI, proxy, receipt log, end-to-end demo.

## Setup

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
cp config/warden.example.toml config/warden.toml
uv run pytest -q
```

`keys/` and `data/` are created on first use and are gitignored.

## Demo

Runs everything locally against a fake GitHub (`scripts/fake_github.py`); no token or network needed.

```bash
uv run python scripts/demo.py
```

It creates keys, has Alice issue a 15-minute slip to `claude-code` for `acme/api` ("open and merge PRs, never merge into main"), then:

1. the agent opens a PR through the proxy: **allowed** (201);
2. the agent tries to merge it into `main`: **blocked** (403, rule `deny[0]:pulls:merge base=main`), and the merge never reaches GitHub;
3. `warden receipts verify` passes on the receipt log;
4. a tampered copy of the log fails verification.

It exits non-zero if any step behaves differently. Output files go to `data/demo/` (wiped each run).

### Live against real GitHub

Use a throwaway repo with a branch that differs from `main`. The PR is really opened; the merge is blocked.

```bash
GITHUB_TOKEN=... uv run python scripts/demo.py --live OWNER/REPO --head BRANCH --workdir data/demo-live
```

Only the proxy gets the token. Better, run the proxy as a GitHub App, so GitHub shows `<app>[bot]` and the installation limits the repos:

```bash
uv run python scripts/demo.py --live OWNER/REPO --head BRANCH \
  --app-id APP_ID --installation-id INSTALLATION_ID --app-key keys/github-app.pem
```

For `warden proxy`, set the same values under `[proxy.github_app]` in the config (see `config/warden.example.toml`).

## CLI

```bash
uv run warden algorithms                       # registered signing algorithms
uv run warden key new --owner alice@example.com
uv run warden key list

# Issue a slip (prints the token; also saved under data/slips/)
uv run warden slip issue --issuer alice@example.com --agent claude-code \
  --repo acme/api --allow contents:read --allow pulls:create \
  --deny "pulls:merge base=main" --ttl 3600

uv run warden slip inspect <token | data/slips/<id>.json | ->   # exit 0 valid, 1 invalid
uv run warden slip revoke <slip_id> --by alice@example.com --reason "task done"
```

Config is read from `--config`, then `$WARDEN_CONFIG`, then `config/warden.toml`.

## Proxy

```bash
uv run warden key new --owner warden-proxy   # once: key that signs receipts
export GITHUB_TOKEN=...        # the proxy's token; agents never see it
uv run warden proxy            # listens on 127.0.0.1:8787 by default
uv run warden actions          # actions a slip can allow or deny
```

Point the agent's GitHub API base URL at the proxy and send two headers:

```bash
curl -X POST http://127.0.0.1:8787/repos/acme/api/pulls \
  -H "X-Warden-Slip: $SLIP" -H "X-Warden-Agent: claude-code" \
  -d '{"title":"Fix","head":"fix","base":"main"}'
```

Blocked calls return 403 with a JSON `warden` object naming the slip, rule and reason.

## Receipts

Every call through the proxy, allowed or blocked, becomes a signed, hash-chained receipt in `data/receipts.jsonl`.

```bash
uv run warden receipts list                         # all receipts
uv run warden receipts list --decision deny --slip <slip_id> --json
uv run warden receipts verify                       # exit 0 if order, chain and signatures check out
```

`verify` prints the head hash. Store it somewhere else too: cutting receipts off the end of the log is only detectable against a saved head.

## Rotating the signing algorithm

1. Set `[signing] algorithm` in the config to the new algorithm ID.
2. `warden key new --owner <approver>` for each approver.
3. `warden key new --owner warden-proxy` for receipts, then restart the proxy.
4. Issue new slips. Old slips and receipts keep verifying with the algorithms recorded on them.
