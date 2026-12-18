"""`warden` command line: keys and slips (issue, inspect, revoke)."""

import argparse
import dataclasses
import json
import os
import sys
import time
import unicodedata
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from warden import config as config_mod
from warden import proxy, signer
from warden.receipts import ReceiptLog, read_receipts, verify_log
from warden.slips import Rule, Scope, Slip, issue_slip, new_key, store, verify_slip


class CliError(Exception):
    pass


def _safe(text: str) -> str:
    """Escape control and format characters (ANSI escapes, bidi overrides) from untrusted fields."""
    return "".join(
        c if unicodedata.category(c) not in ("Cc", "Cf") else (f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}")
        for c in text
    )


def _ts(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_deny(text: str) -> Rule:
    """'pulls:merge base=main' -> Rule('pulls:merge', {'base': 'main'})."""
    parts = text.split()
    if not parts:
        raise CliError("bad --deny: empty rule")
    when = {}
    for c in parts[1:]:
        k, sep, v = c.partition("=")
        if not (k and sep and v):
            raise CliError(f"bad --deny {text!r}: conditions must be key=value")
        when[k] = v
    return Rule(parts[0], when)


def _read_slip(arg: str) -> Slip:
    if arg == "-":
        return Slip.from_token(sys.stdin.read().strip())
    try:
        is_file = Path(arg).is_file()
    except OSError:  # a long token is not a valid file name
        is_file = False
    if is_file:
        return Slip.from_dict(json.loads(Path(arg).read_text()))
    return Slip.from_token(arg)


def cmd_algorithms(cfg, args) -> int:
    for alg in signer.algorithms():
        print(alg + ("  (configured)" if alg == cfg.algorithm else ""))
    return 0


def cmd_key_new(cfg, args) -> int:
    key, priv = new_key(args.owner, cfg.algorithm, int(time.time()))
    store.save_key(cfg.keys_dir, key, priv)
    print(f"{key.kid}  {key.alg}  {key.owner}")
    return 0


def cmd_key_list(cfg, args) -> int:
    for k in sorted(store.load_keyring(cfg.keys_dir).values(), key=lambda k: k.created_at):
        print(f"{k.kid}  {k.alg}  {k.owner}  created {_ts(k.created_at)}")
    return 0


def cmd_slip_issue(cfg, args) -> int:
    key = store.find_signing_key(cfg.keys_dir, args.issuer, cfg.algorithm)
    if key is None:
        raise CliError(f"no signing key for {args.issuer!r} with algorithm {cfg.algorithm!r}; run `warden key new`")
    scope = Scope(tuple(args.repo), tuple(args.allow), tuple(_parse_deny(d) for d in args.deny))
    unknown = sorted({*scope.allow, *(r.action for r in scope.deny)} - set(proxy.ACTIONS))
    if unknown:
        raise CliError(f"unknown action(s) {', '.join(unknown)}; known: {', '.join(proxy.ACTIONS)}")
    slip = issue_slip(
        args.agent, key, store.load_private_key(cfg.keys_dir, key.kid), scope,
        args.ttl or cfg.default_ttl_seconds, int(time.time()),
    )
    path = store.save_slip(cfg.slips_dir, slip)
    print(f"issued slip {slip.slip_id} -> {path}", file=sys.stderr)
    print(slip.to_token())
    return 0


def cmd_slip_inspect(cfg, args) -> int:
    slip = _read_slip(args.slip)
    decision = verify_slip(slip, store.load_keyring(cfg.keys_dir), int(time.time()), store.load_revoked(cfg.revocations))
    if args.json:
        print(json.dumps({"slip": slip.to_dict(), "decision": asdict(decision)}, indent=2))
    else:
        rows = [
            ("slip", slip.slip_id),
            ("agent", slip.agent_id),
            ("issuer", slip.issuer),
            ("issued", _ts(slip.issued_at)),
            ("expires", _ts(slip.expires_at)),
            ("alg / kid", f"{slip.alg} / {slip.kid}"),
            ("repos", ", ".join(slip.scope.repos) or "(none)"),
            ("allow", ", ".join(slip.scope.allow) or "(none)"),
            ("deny", "; ".join(r.describe() for r in slip.scope.deny) or "(none)"),
            ("status", f"{'VALID' if decision.allowed else 'INVALID'}: {decision.reason}"),
        ]
        for name, value in rows:
            print(_safe(f"{name:<10} {value}"))
    return 0 if decision.allowed else 1


def cmd_slip_revoke(cfg, args) -> int:
    store.revoke(cfg.revocations, args.slip_id, args.by, args.reason, int(time.time()))
    print(f"revoked {args.slip_id}")
    return 0


def cmd_actions(cfg, args) -> int:
    print("\n".join(proxy.ACTIONS))
    return 0


def build_proxy(cfg, token, quiet: bool = False):
    """Proxy server wired to the receipt log. Every decision is receipted before forwarding."""
    from warden.proxy.server import log_outcome, pr_base_lookup

    key = store.find_signing_key(cfg.keys_dir, cfg.receipt_signer, cfg.algorithm)
    if key is None:
        raise CliError(
            f"no receipt signing key for {cfg.receipt_signer!r} with algorithm {cfg.algorithm!r}; "
            f"run `warden key new --owner {cfg.receipt_signer}`"
        )
    log = ReceiptLog(cfg.receipts_path, key, store.load_private_key(cfg.keys_dir, key.kid), cfg.digest)

    def record(outcome):
        log.append(outcome.to_record())
        if not quiet:
            log_outcome(outcome)

    enforcer = proxy.Enforcer(cfg.keys_dir, cfg.revocations, pr_base_lookup(cfg.upstream, token))
    try:
        server = proxy.make_server(cfg.proxy_host, cfg.proxy_port, enforcer, cfg.upstream, token, record)
    except Exception:
        log.close()
        raise
    return server, log


def cmd_proxy(cfg, args) -> int:
    if cfg.github_app_id:
        from warden.proxy.github_app import GitHubAppToken

        token = GitHubAppToken(cfg.upstream, cfg.github_app_id, cfg.github_installation_id, cfg.github_app_key)
        token()  # fail at start if the app key or installation is wrong
        print(f"GitHub identity: app {cfg.github_app_id}, installation {cfg.github_installation_id}", file=sys.stderr)
    else:
        token = os.environ.get(cfg.token_env)
        if not token:
            print(f"warning: ${cfg.token_env} is not set; forwarding without a GitHub token", file=sys.stderr)
    cfg = dataclasses.replace(cfg, proxy_host=args.host or cfg.proxy_host, proxy_port=args.port or cfg.proxy_port)
    server, log = build_proxy(cfg, token)
    print(f"warden proxy on http://{cfg.proxy_host}:{server.server_port} -> {cfg.upstream}; "
          f"receipts -> {cfg.receipts_path}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        log.close()
    return 0


RECEIPT_FILTERS = ("slip_id", "agent_id", "issuer", "decision", "repo", "action")


def cmd_receipts_list(cfg, args) -> int:
    rows = [r for r in read_receipts(cfg.receipts_path)
            if all(getattr(args, f) in (None, getattr(r, f)) for f in RECEIPT_FILTERS)]
    if args.limit:
        rows = rows[-args.limit:]
    for r in rows:
        if args.json:
            print(json.dumps(r.to_dict(), sort_keys=True))
        else:
            print(_safe(f"{r.seq:>5} {_ts(r.ts)} {r.decision.upper():<5} {r.method:<5} {r.action or '-':<15} "
                        f"{r.repo or '-':<20} {r.rule}  slip={r.slip_id or '-'} issuer={r.issuer or '-'} agent={r.agent_id or '-'}"))
    return 0


def cmd_receipts_verify(cfg, args) -> int:
    check = verify_log(cfg.receipts_path, store.load_keyring(cfg.keys_dir), cfg.receipt_signer)
    if check.ok:
        print(f"OK: {check.count} receipts verified; head {check.head or '(empty)'}")
        return 0
    print(f"FAIL after {check.count} good receipts: {check.error}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="warden", description="Verifiable permission slips for AI agents.")
    p.add_argument("--config", help=f"config file (default: $WARDEN_CONFIG or {config_mod.DEFAULT_PATH})")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("algorithms", help="list signing algorithms").set_defaults(fn=cmd_algorithms)
    sub.add_parser("actions", help="list actions a slip can allow or deny").set_defaults(fn=cmd_actions)

    px = sub.add_parser("proxy", help="run the GitHub API proxy")
    px.add_argument("--host")
    px.add_argument("--port", type=int)
    px.set_defaults(fn=cmd_proxy)

    key = sub.add_parser("key", help="manage signing keys").add_subparsers(dest="key_cmd", required=True)
    kn = key.add_parser("new", help="generate a key for a human approver (uses configured algorithm)")
    kn.add_argument("--owner", required=True, help="approver identity, e.g. alice@example.com")
    kn.set_defaults(fn=cmd_key_new)
    key.add_parser("list", help="list public keys").set_defaults(fn=cmd_key_list)

    slip = sub.add_parser("slip", help="issue, inspect, revoke slips").add_subparsers(dest="slip_cmd", required=True)
    si = slip.add_parser("issue", help="sign a slip; prints the token")
    si.add_argument("--issuer", required=True, help="approving human; must own a key")
    si.add_argument("--agent", required=True, help="agent ID the slip is for")
    si.add_argument("--repo", action="append", required=True, help="owner/name or owner/* (repeatable)")
    si.add_argument("--allow", action="append", default=[], help="allowed action, e.g. pulls:create (repeatable)")
    si.add_argument("--deny", action="append", default=[], help="deny rule, e.g. 'pulls:merge base=main' (repeatable)")
    si.add_argument("--ttl", type=int, help="lifetime in seconds (default from config)")
    si.set_defaults(fn=cmd_slip_issue)

    sx = slip.add_parser("inspect", help="decode and verify a slip (token, JSON file, or - for stdin)")
    sx.add_argument("slip")
    sx.add_argument("--json", action="store_true")
    sx.set_defaults(fn=cmd_slip_inspect)

    rc = sub.add_parser("receipts", help="query and verify the receipt log").add_subparsers(dest="rc_cmd", required=True)
    rl = rc.add_parser("list", help="list receipts, oldest first")
    rl.add_argument("--slip", dest="slip_id")
    rl.add_argument("--agent", dest="agent_id")
    rl.add_argument("--issuer")
    rl.add_argument("--decision", choices=("allow", "deny"))
    rl.add_argument("--repo")
    rl.add_argument("--action")
    rl.add_argument("--limit", type=int, help="only the last N matches")
    rl.add_argument("--json", action="store_true", help="one JSON receipt per line")
    rl.set_defaults(fn=cmd_receipts_list)
    rc.add_parser("verify", help="verify order, hash chain and signatures").set_defaults(fn=cmd_receipts_verify)

    sr = slip.add_parser("revoke", help="revoke a slip by ID")
    sr.add_argument("slip_id")
    sr.add_argument("--by", required=True, help="who revokes it")
    sr.add_argument("--reason", default="")
    sr.set_defaults(fn=cmd_slip_revoke)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(config_mod.load(args.config), args)
    except (CliError, ValueError, OSError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
