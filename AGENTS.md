# Instructions for AI agents

This repository is **Warden**, a permission gateway for AI agents that work on GitHub.

## If you are an agent that needs GitHub access

You get GitHub only through Warden's MCP server (`warden mcp`, with `WARDEN_AGENT_TOKEN` set). You have no GitHub token, and you need none.

1. `request_slip(repos=["owner/name"], preset="fix", reason="<one line>")`
   - `fix`: read, create `warden/*` branches from the trusted source, edit files outside `.github/` with the Contents API and open PRs. Never merge.
   - `read`: read only.
2. Tell the human the `request_id` and the returned `next` step. Detached approval uses export, human signing and import. Wait for an active slip.
3. Poll `slip_status()` until `slip` is `active`.
4. Do the work with these tools: `read_file`, `create_branch` (name it `warden/<topic>`), `write_file`, `open_pull_request`, and `github` for any other REST call.
5. A call that returns `decision: deny` was blocked. Read the `rule` and `reason`. **Do not retry blocked high-risk actions.** Tripwire rules (merging, writing outside `warden/*`, approving reviews) revoke your slip. Ask the human instead.
6. Leave merging to a human. Your PR is the deliverable.
7. A new slip replaces your old one. If your token stops working (`401`), a human used the kill switch: stop and ask.

## If you are an agent working on this codebase

- Code is in `src/warden/`, tests in `tests/`.
- Run `uv run --extra pq pytest -q`.
- Only `src/warden/signer/` may name a crypto algorithm (`tests/test_no_algorithm_names.py` enforces this).
- New slip fields must be left out of the signed payload when empty, so older slips still verify (`tests/fixtures/legacy_slip_v1.json`).
- Read `CLAUDE.md` for the design.
