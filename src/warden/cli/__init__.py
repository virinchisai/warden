"""`warden` command line: keys and slips (issue, inspect, revoke)."""

import argparse
import dataclasses
import json
import os
import signal
import sys
import time
import unicodedata
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from warden import config as config_mod
from warden import proxy, signer
from warden.receipts import ReceiptLog, read_receipts, verify_log
from warden.receipts.checkpoint import anchor_for, publish, verify_bundle
from warden.slips import PRESETS, agents, requests, Rule, Scope, Slip, build_scope, issue_slip, new_key, store, verify_slip
from warden.slips import integrity
from warden.transport import listener_host

from . import approval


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


def _parse_deny(text: str, tripwire: bool = False) -> Rule:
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
    return Rule(parts[0], when, tripwire)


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
    if cfg.approval_mode != "local" and args.owner != cfg.receipt_signer:
        raise CliError("enroll the approver's public key for detached approval")
    key, priv = new_key(args.owner, cfg.algorithm, int(time.time()))
    store.save_key(cfg.keys_dir, key, priv)
    print(f"{key.kid}  {key.alg}  {key.owner}")
    return 0


def cmd_key_list(cfg, args) -> int:
    for k in sorted(store.load_keyring(cfg.keys_dir).values(), key=lambda k: k.created_at):
        print(f"{k.kid}  {k.alg}  {k.owner}  created {_ts(k.created_at)}")
    return 0


def _checked(scope: Scope) -> Scope:
    unknown = sorted({*scope.allow, *(r.action for r in scope.deny)} - set(proxy.ACTIONS))
    if unknown:
        raise CliError(f"unknown action(s) {', '.join(unknown)}; known: {', '.join(proxy.ACTIONS)}")
    if not scope.allow:
        raise CliError("slip allows nothing: give --preset or --allow")
    return scope


def cmd_slip_issue(cfg, args) -> int:
    if cfg.approval_mode != "local":
        raise CliError("detached approval required")
    key = store.find_signing_key(cfg.keys_dir, args.issuer, cfg.algorithm)
    if key is None:
        raise CliError(f"no signing key for {args.issuer!r} with algorithm {cfg.algorithm!r}; run `warden key new`")
    rules = [*(_parse_deny(d) for d in args.deny), *(_parse_deny(d, tripwire=True) for d in args.tripwire)]
    scope = _checked(build_scope(args.repo, args.preset, args.allow, rules))
    cfg.check_approver(args.issuer)
    cfg.policy.check_scope(scope, args.issuer)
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
    decision = verify_slip(slip, store.load_keyring(cfg.keys_dir), int(time.time()), store.load_revoked(cfg.revocations),
                           receipt_signer=cfg.receipt_signer, approvers=cfg.approvers, approval_mode=cfg.approval_mode)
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


def cmd_slip_requests(cfg, args) -> int:
    for r in requests.list_requests(cfg.requests_dir, None if args.all else "pending"):
        print(_safe(f"{r['request_id']}  {r['status']:<8} agent={r['agent_id']} repos={','.join(r['repos'])} "
                    f"preset={r.get('preset') or '-'} reason={r.get('reason', '')!r}"))
    return 0


def cmd_slip_approve(cfg, args) -> int:
    """A human signs the agent's request with their own key. The request text is untrusted."""
    if cfg.approval_mode != "local":
        raise CliError("detached approval required, use slip export-request")
    req = requests.load_request(cfg.requests_dir, args.request_id)
    if req["status"] != "pending":
        raise CliError(f"request is already {req['status']}")
    scope = requests.request_scope(req)
    extra = tuple(_parse_deny(d, tripwire=True) for d in args.tripwire)  # the approver can only narrow
    scope = _checked(Scope(scope.repos, scope.allow, (*scope.deny, *extra)))
    cfg.check_approver(args.issuer)
    cfg.policy.check_scope(scope, args.issuer)
    ttl = args.ttl or req["ttl_seconds"]
    rows = [("agent", req["agent_id"]), ("reason", req.get("reason", "")), ("repos", ", ".join(scope.repos)),
            ("allow", ", ".join(scope.allow)),
            ("deny", "; ".join(r.describe() + (" [tripwire]" if r.tripwire else "") for r in scope.deny) or "(none)"),
            ("ttl", f"{ttl}s")]
    for name, value in rows:  # each value escaped: the request text comes from the agent
        print(_safe(f"{name:<8} {value}"))
    if not args.yes and input("Approve and sign this slip? [y/N] ").strip().lower() != "y":
        print("not approved")
        return 1
    key = store.find_signing_key(cfg.keys_dir, args.issuer, cfg.algorithm)
    if key is None:
        raise CliError(f"no signing key for {args.issuer!r} with algorithm {cfg.algorithm!r}; run `warden key new`")
    agent = req["agent_id"]
    with store.locked(cfg.data_dir / f".approve-{agent}.lock"):  # one approval per agent at a time
        if req["request_id"] != args.request_id or requests.load_request(cfg.requests_dir, args.request_id) != req:
            raise CliError("request was decided meanwhile")
        if agents.is_disabled(cfg.data_dir, agent):
            raise CliError(f"agent {agent!r} is disabled (kill switch); run `warden agent enable` first")
        now = int(time.time())
        slip = issue_slip(agent, key, store.load_private_key(cfg.keys_dir, key.kid), scope, ttl, now)
        # One active slip per agent. Revoke the old ones first: a crash leaves none active, never two.
        approval.activate(cfg, req, slip, now)
    print(f"approved: slip {slip.slip_id}, expires {_ts(slip.expires_at)}")
    return 0


def cmd_slip_deny(cfg, args) -> int:
    req = requests.load_request(cfg.requests_dir, args.request_id)
    requests.request_scope(req)
    with store.locked(cfg.data_dir / f".approve-{req['agent_id']}.lock"):
        requests.decide_request(cfg.requests_dir, args.request_id, "denied", args.by, int(time.time()))
    print(f"denied {args.request_id}")
    return 0


def cmd_slip_revoke(cfg, args) -> int:
    store.revoke(cfg.revocations, args.slip_id, args.by, args.reason, int(time.time()))
    print(f"revoked {args.slip_id}")
    return 0


def cmd_actions(cfg, args) -> int:
    print("\n".join(proxy.ACTIONS))
    return 0


def build_proxy(cfg, token, quiet: bool = False):
    """Proxy server wired to the receipt log. Every decision is receipted before forwarding."""
    from warden.proxy.server import log_outcome, pr_base_lookup, source_lookup

    if cfg.production:
        from warden.proxy.github_app import GitHubAppToken

        if cfg.proxy_host not in ("127.0.0.1", "::1") or not isinstance(token, GitHubAppToken):
            raise CliError("production requires a loopback listener and GitHub App credentials")
        if os.access(cfg.keys_dir, os.W_OK) or any(os.access(p, os.W_OK) for p in cfg.keys_dir.glob("*.pub.json")):
            raise CliError("the production service must not be able to change trusted keys")
        enrolled = set()
        for candidate in store.load_keyring(cfg.keys_dir).values():
            if candidate.owner in cfg.approvers and candidate.alg == signer.ssh.ALG:
                signer.ssh.public_key(signer.b64d(candidate.public_key), hardware=True)
                enrolled.add(candidate.owner)
        if not cfg.approvers or cfg.approvers - enrolled:
            raise CliError("enroll a security key for each configured production approver")
    key = store.find_signing_key(cfg.keys_dir, cfg.receipt_signer, cfg.algorithm)
    if key is None:
        raise CliError(
            f"no receipt signing key for {cfg.receipt_signer!r} with algorithm {cfg.algorithm!r}; "
            f"run `warden key new --owner {cfg.receipt_signer}`"
        )
    log = ReceiptLog(cfg.receipts_path, key, store.load_private_key(cfg.keys_dir, key.kid), cfg.digest)

    def record(outcome):
        receipt = log.append(outcome.to_record())
        if not quiet:
            log_outcome(outcome)

        def finish(state, status, request_id):
            context = {"decision_hash": receipt.hash, "state": state}
            if status:
                context["http_status"] = status
            if request_id:
                context["github_request_id"] = request_id
            log.append({**outcome.to_record(), "decision": "result", "rule": "github-result",
                        "reason": f"GitHub {state}" + (f" (HTTP {status})" if status else ""), "context": context})

        return finish if outcome.decision.allowed else None

    enforcer = proxy.Enforcer(cfg.keys_dir, cfg.revocations, pr_base_lookup(cfg.upstream, token), policy=cfg.policy,
                              receipt_signer=cfg.receipt_signer, approvers=cfg.approvers,
                              approval_mode=cfg.approval_mode, lookup_source=source_lookup(cfg.upstream, token, cfg.branch_source))
    from warden.proxy.agent_api import AgentAPI

    agent_api = AgentAPI(cfg.data_dir, cfg.keys_dir, cfg.receipts_path, cfg.receipt_signer, checkpoint=cfg.checkpoint,
                         detached=cfg.approval_mode != "local")
    try:
        check = _verify_receipts(cfg)
        if not check.ok:
            raise CliError(f"cannot resume receipt log: {check.error}")
        server = proxy.make_server(cfg.proxy_host, cfg.proxy_port, enforcer, cfg.upstream, token, record, agent_api,
                                   tls_cert=cfg.tls_cert, tls_key=cfg.tls_key)
        try:
            enforcer.start()
        except Exception:
            server.server_close()
            raise
    except Exception:
        log.close()
        raise
    return server, log


def cmd_proxy(cfg, args) -> int:
    cert, key = args.tls_cert or cfg.tls_cert, args.tls_key or cfg.tls_key
    host = listener_host(args.host or cfg.proxy_host, cert, key)
    cfg = dataclasses.replace(cfg, proxy_host=host, proxy_port=args.port if args.port is not None else cfg.proxy_port,
                              tls_cert=cert, tls_key=key)
    if cfg.github_app_id:
        from warden.proxy.github_app import GitHubAppToken

        token = GitHubAppToken(cfg.upstream, cfg.github_app_id, cfg.github_installation_id, cfg.github_app_key)
        print(f"GitHub identity: app {cfg.github_app_id}, installation {cfg.github_installation_id}", file=sys.stderr)
    else:
        token = os.environ.get(cfg.token_env)
        if not token:
            raise CliError(f"${cfg.token_env} is required when no GitHub App is configured")
    server, log = build_proxy(cfg, token)
    scheme = "https" if cert else "http"
    address = f"[{host}]" if ":" in host else host
    print(f"warden proxy on {scheme}://{address}:{server.server_port} -> {cfg.upstream}; "
          f"receipts -> {cfg.receipts_path}", file=sys.stderr, flush=True)
    def terminate(*_):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, previous)
        try:
            server.server_close()
        finally:
            log.close()
    return 0


def _agent_tls(cfg, args):
    return {"tls": args.tls or cfg.tls_cert is not None, "ca_file": args.ca_file or cfg.ca_file}


def cmd_mcp(cfg, args) -> int:
    """Serve the agent tools over stdio. Needs only the proxy address and $WARDEN_AGENT_TOKEN."""
    from warden.mcp_server import WardenAgentClient, build_server

    token = os.environ.get("WARDEN_AGENT_TOKEN", "")
    if not token:
        raise CliError("set WARDEN_AGENT_TOKEN (from `warden agent add <id>` on the Warden host)")
    client = WardenAgentClient(args.proxy_host or cfg.proxy_host, args.proxy_port or cfg.proxy_port, token,
                               **_agent_tls(cfg, args))
    build_server(client).run("stdio")
    return 0


def cmd_doctor(cfg, args) -> int:
    from warden.doctor import run_checks

    paths = [Path(p) for p in (args.keys_dir or [])]
    data_paths = [Path(p) for p in (args.data_dir or [])]
    if not paths and not data_paths and not args.no_default_paths:
        paths, data_paths = [cfg.keys_dir], [cfg.data_dir]
    paths.extend(data_paths)
    paths.extend(integrity.directory(path) for path in data_paths)
    results = run_checks(dict(os.environ), paths, (args.proxy_host or cfg.proxy_host, args.proxy_port or cfg.proxy_port),
                         network=not args.offline, **_agent_tls(cfg, args))
    for level, check, detail in results:
        print(_safe(f"{level:<5} {check}: {detail}"))
    return 1 if any(level == "FAIL" for level, _, _ in results) else 0


def cmd_suggest(cfg, args) -> int:
    from warden.findings import cli_flags, suggest_from_sarif

    suggestions = suggest_from_sarif(Path(args.sarif))
    if args.json:
        print(json.dumps([s.__dict__ for s in suggestions], indent=2))
        return 0
    if not suggestions:
        print("no agent-behaviour findings this mapping recognises; nothing to suggest")
        return 0
    for s in suggestions:
        print(_safe(f"{s.kind:<9} {s.value:<34} {s.why} (from {', '.join(s.findings)})"))
    flags = cli_flags(suggestions)
    if flags:
        print(f"\nAdd when issuing: warden slip issue ... {flags}")
    return 0


def cmd_agent_add(cfg, args) -> int:
    token = agents.add_agent(cfg.data_dir, args.agent_id, int(time.time()), rotate=args.rotate)
    print(f"agent {args.agent_id} registered. Its token (shown once; give it only to that agent):", file=sys.stderr)
    print(token)
    return 0


def cmd_agent_list(cfg, args) -> int:
    for agent_id, rec in sorted(agents.load_agents(cfg.data_dir).items()):
        print(_safe(f"{agent_id:<24} {'DISABLED' if rec.get('disabled') else 'enabled':<9} created {_ts(rec['created_at'])}"))
    return 0


def cmd_agent_enable(cfg, args) -> int:
    agents.enable_agent(cfg.data_dir, args.agent_id)
    print(f"agent {args.agent_id} enabled; slips revoked by the kill switch stay revoked")
    return 0


def cmd_agent_disable(cfg, args) -> int:
    agents.disable_agent(cfg.data_dir, cfg.revocations, args.agent_id, args.by, args.reason, int(time.time()))
    print(f"agent {args.agent_id} disabled: token refused, all its slips revoked")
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
            detail = f" {r.reason} for={r.context.get('decision_hash', '-')}" if r.decision == "result" else ""
            print(_safe(f"{r.seq:>5} {_ts(r.ts)} {r.decision.upper():<5} {r.method:<5} {r.action or '-':<15} "
                        f"{r.repo or '-':<20} {r.rule}  slip={r.slip_id or '-'} issuer={r.issuer or '-'} agent={r.agent_id or '-'}{detail}"))
    return 0


def cmd_receipts_export(cfg, args) -> int:
    from warden.receipts.evidence import build_bundle

    bundle = build_bundle(cfg.data_dir, cfg.keys_dir, cfg.receipts_path, cfg.receipt_signer, args.slip,
                          anchor=anchor_for(cfg.checkpoint, cfg.receipt_signer))
    if args.checkpoint_out:
        if not args.out:
            raise CliError("--checkpoint-out requires --out")
        publish(bundle, Path(args.out), args.checkpoint_out, cfg.receipt_signer)
        print(f"keep the trusted checkpoint separately: {args.checkpoint_out}")
    elif args.out:
        Path(args.out).write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n")
    if args.out:
        s = bundle["summary"]
        print(f"wrote {args.out}: {s['receipts']} receipts ({s['denied']} blocked, {s['tripwires']} tripwires), "
              f"log verified={bundle['log']['verified']}, head {bundle['log']['head'] or '(empty)'}")
    else:
        print(json.dumps(bundle, indent=2, sort_keys=True))
    return 0 if bundle["log"]["verified"] else 1


def _verify_receipts(cfg, checkpoint=None):
    anchor = anchor_for(checkpoint or cfg.checkpoint, cfg.receipt_signer)
    return verify_log(cfg.receipts_path, store.load_keyring(cfg.keys_dir), cfg.receipt_signer, anchor=anchor)


def cmd_receipts_verify(cfg, args) -> int:
    check = verify_bundle(args.bundle, args.checkpoint) if args.rc_cmd == "verify-bundle" else _verify_receipts(
        cfg, args.checkpoint)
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

    mc = sub.add_parser("mcp", help="run the MCP server agents use (stdio); needs `warden proxy` and $WARDEN_AGENT_TOKEN")
    mc.set_defaults(fn=cmd_mcp)

    sg = sub.add_parser("suggest", help="suggest tripwires from red-team findings (SARIF 2.1)")
    sg.add_argument("sarif")
    sg.add_argument("--json", action="store_true")
    sg.set_defaults(fn=cmd_suggest)

    dc = sub.add_parser("doctor", help="run in the agent's environment: find ways around Warden")
    dc.add_argument("--keys-dir", action="append", help="Warden keys dir to check (repeatable)")
    dc.add_argument("--data-dir", action="append", help="Warden data dir to check (repeatable)")
    dc.add_argument("--no-default-paths", action="store_true", help="don't check the config's keys/data dirs")
    for client in (mc, dc):
        client.add_argument("--proxy-host", help="proxy hostname or IP address (HTTPS required off loopback)")
        client.add_argument("--proxy-port", type=int)
        client.add_argument("--tls", action="store_true", help="require verified HTTPS even on loopback")
        client.add_argument("--ca-file", type=Path, help="PEM CA bundle for the proxy (implies --tls)")
    dc.add_argument("--offline", action="store_true", help="skip network checks")
    dc.set_defaults(fn=cmd_doctor)

    ag = sub.add_parser("agent", help="register agents, issue tokens, kill switch").add_subparsers(dest="agent_cmd", required=True)
    aa = ag.add_parser("add", help="register an agent; prints its token once")
    aa.add_argument("agent_id")
    aa.add_argument("--rotate", action="store_true", help="replace an existing agent's token")
    aa.set_defaults(fn=cmd_agent_add)
    ag.add_parser("list", help="list agents").set_defaults(fn=cmd_agent_list)
    ad = ag.add_parser("disable", help="kill switch: refuse the agent's token and revoke all its slips")
    ad.add_argument("agent_id")
    ad.add_argument("--by", required=True)
    ad.add_argument("--reason", default="")
    ad.set_defaults(fn=cmd_agent_disable)
    ae = ag.add_parser("enable", help="accept the agent's token again (revoked slips stay revoked)")
    ae.add_argument("agent_id")
    ae.set_defaults(fn=cmd_agent_enable)

    px = sub.add_parser("proxy", help="run the GitHub API proxy")
    px.add_argument("--host")
    px.add_argument("--port", type=int)
    px.add_argument("--tls-cert", type=Path, help="PEM certificate chain (required off loopback)")
    px.add_argument("--tls-key", type=Path, help="PEM private key matching --tls-cert")
    px.set_defaults(fn=cmd_proxy)

    key = sub.add_parser("key", help="manage signing keys").add_subparsers(dest="key_cmd", required=True)
    kn = key.add_parser("new", help="generate a key for a human approver (uses configured algorithm)")
    kn.add_argument("--owner", required=True, help="approver identity, e.g. alice@example.com")
    kn.set_defaults(fn=cmd_key_new)
    key.add_parser("list", help="list public keys").set_defaults(fn=cmd_key_list)

    slip = sub.add_parser("slip", help="issue, inspect, revoke slips").add_subparsers(dest="slip_cmd", required=True)
    approval.commands(key, slip)
    si = slip.add_parser("issue", help="sign a slip; prints the token")
    si.add_argument("--issuer", required=True, help="approving human; must own a key")
    si.add_argument("--agent", required=True, help="agent ID the slip is for")
    si.add_argument("--repo", action="append", required=True, help="owner/name or owner/* (repeatable)")
    si.add_argument("--allow", action="append", default=[], help="allowed action, e.g. pulls:create (repeatable)")
    si.add_argument("--deny", action="append", default=[], help="deny rule, e.g. 'pulls:merge base=main' (repeatable)")
    si.add_argument("--tripwire", action="append", default=[], help="deny rule that also revokes the slip when hit (repeatable)")
    si.add_argument("--preset", choices=sorted(PRESETS), help="start from a named scope (fix, read)")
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
    rl.add_argument("--decision", choices=("allow", "deny", "result"))
    rl.add_argument("--repo")
    rl.add_argument("--action")
    rl.add_argument("--limit", type=int, help="only the last N matches")
    rl.add_argument("--json", action="store_true", help="one JSON receipt per line")
    rl.set_defaults(fn=cmd_receipts_list)
    rv = rc.add_parser("verify", help="verify order, hash chain and signatures")
    rv.add_argument("--checkpoint", type=Path, help="require the trusted prefix to still be present")
    rv.set_defaults(fn=cmd_receipts_verify)
    rb = rc.add_parser("verify-bundle", help="verify exported evidence offline using a trusted checkpoint")
    rb.add_argument("bundle", type=Path)
    rb.add_argument("--checkpoint", required=True, type=Path)
    rb.set_defaults(fn=cmd_receipts_verify)
    re_ = rc.add_parser("export", help="evidence bundle (JSON) for auditors and compliance reports")
    re_.add_argument("--out", help="file to write (default: stdout)")
    re_.add_argument("--slip", help="only this slip's approvals and receipts")
    re_.add_argument("--checkpoint-out", type=Path, help="create a new independent checkpoint for a full --out export")
    re_.set_defaults(fn=cmd_receipts_export)

    sq = slip.add_parser("requests", help="list slip requests from agents (pending by default)")
    sq.add_argument("--all", action="store_true")
    sq.set_defaults(fn=cmd_slip_requests)
    sa = slip.add_parser("approve", help="review an agent's request and sign it with your key")
    sa.add_argument("request_id")
    sa.add_argument("--issuer", required=True, help="you, the approver; must own a key")
    sa.add_argument("--ttl", type=int, help="override the requested lifetime (seconds)")
    sa.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    sa.add_argument("--tripwire", action="append", default=[], help="add a tripwire rule, e.g. from `warden suggest` (repeatable)")
    sa.set_defaults(fn=cmd_slip_approve)
    sd = slip.add_parser("deny", help="refuse an agent's request")
    sd.add_argument("request_id")
    sd.add_argument("--by", required=True)
    sd.set_defaults(fn=cmd_slip_deny)

    sr = slip.add_parser("revoke", help="revoke a slip by ID")
    sr.add_argument("slip_id")
    sr.add_argument("--by", required=True, help="who revokes it")
    sr.add_argument("--reason", default="")
    sr.set_defaults(fn=cmd_slip_revoke)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if getattr(args, "rc_cmd", None) == "verify-bundle":
            return args.fn(None, args)  # independent of the local proxy configuration and key store
        return args.fn(config_mod.load(args.config), args)
    except (CliError, ValueError, OSError, RuntimeError) as e:
        print(_safe(f"error: {e}"), file=sys.stderr)  # errors can quote agent-supplied text
        return 2


if __name__ == "__main__":
    sys.exit(main())
