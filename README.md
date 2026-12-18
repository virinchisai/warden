# Warden

Short-lived, signed permission slips for AI security agents, enforced by a proxy
in front of the GitHub API, with a signed, hash-chained audit log. The signing
algorithm is a config setting, so it can move to post-quantum without code changes.

Status: milestones 1–2 of 5 (data model, signer, CLI). Proxy, receipt log and demo come next.

## Setup

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
cp config/warden.example.toml config/warden.toml
uv run pytest -q
```

`keys/` and `data/` are created on first use and are gitignored.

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

## Rotating the signing algorithm

1. Set `[signing] algorithm` in the config to the new algorithm ID.
2. `warden key new --owner <approver>` for each approver.
3. Issue new slips. Old slips keep verifying with the algorithm recorded on them.
