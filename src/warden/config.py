"""Config loading. The signing algorithm is a setting, not code."""

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from warden import signer
from warden.policy import Policy
from warden.proxy.routes import ACTIONS
from warden.slips import MAX_TTL_SECONDS, PRESETS

DEFAULT_PATH = "config/warden.toml"


@dataclass(frozen=True)
class Config:
    algorithm: str = signer.DEFAULT_ALG  # for NEW keys and signatures only
    digest: str = signer.DEFAULT_DIGEST
    keys_dir: Path = Path("keys")  # relative paths resolve against the working directory
    data_dir: Path = Path("data")
    default_ttl_seconds: int = 3600
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8787
    upstream: str = "https://api.github.com"
    branch_source: str = "main"
    token_env: str = "GITHUB_TOKEN"  # name of the env var holding the proxy's GitHub token
    receipt_signer: str = "warden-proxy"  # key owner whose key signs receipts
    # GitHub App identity for the proxy. When app_id is set it replaces token_env.
    github_app_id: str = ""
    github_installation_id: str = ""
    github_app_key: Path | None = None  # the app's .pem private key
    tls_cert: Path | None = None  # proxy certificate chain
    tls_key: Path | None = None  # proxy private key
    ca_file: Path | None = None  # agent trust bundle for the proxy
    production: bool = False
    policy: Policy = Policy()
    approvers: frozenset[str] = frozenset()
    approval_mode: str = "local"
    checkpoint: Path | None = None

    def check_approver(self, issuer: str):
        if issuer in ("warden-proxy", self.receipt_signer) or issuer not in self.approvers:
            raise ValueError(f"{issuer!r} is not a trusted slip approver")

    @property
    def slips_dir(self) -> Path:
        return self.data_dir / "slips"

    @property
    def requests_dir(self) -> Path:
        return self.data_dir / "requests"

    @property
    def revocations(self) -> Path:
        return self.data_dir / "revocations.jsonl"

    @property
    def receipts_path(self) -> Path:
        return self.data_dir / "receipts.jsonl"


def load(path: str | None = None) -> Config:
    """Load from `path`, else $WARDEN_CONFIG, else config/warden.toml, else defaults.
    A path that was named explicitly must exist."""
    explicit = path or os.environ.get("WARDEN_CONFIG")
    p = Path(explicit or DEFAULT_PATH)
    if not p.exists():
        if explicit:
            raise ValueError(f"config file not found: {p}")
        return Config()
    raw = tomllib.loads(p.read_text())
    signing, paths, slips = raw.get("signing", {}), raw.get("paths", {}), raw.get("slips", {})
    proxy, receipts = raw.get("proxy", {}), raw.get("receipts", {})
    app = proxy.get("github_app", {})
    if "checkpoint" in receipts and not (isinstance(receipts["checkpoint"], str) and receipts["checkpoint"].strip()):
        raise ValueError("receipts.checkpoint must be a non-empty file path")

    def tls_path(name: str) -> Path | None:
        if name not in proxy:
            return None
        if not isinstance(proxy[name], str) or not proxy[name].strip():
            raise ValueError(f"proxy.{name} must be a non-empty file path")
        return Path(proxy[name])

    policy = Policy.parse(raw["policy"], ACTIONS) if "policy" in raw else Policy()
    production = proxy.get("production", False)
    if not isinstance(production, bool):
        raise ValueError("proxy.production must be a boolean")
    if production:
        if policy.grants is None:
            raise ValueError("production requires an explicit organization policy")
        actions = set(PRESETS["read"]["allow"]) | set(PRESETS["fix"]["allow"])
        if any(action not in actions for _, _, action in policy.grants):
            raise ValueError("production grants must stay within read and fix actions")
        reviewed = proxy.get("ci_reviewed_repositories", [])
        repos = {repo for repo, _, _ in policy.grants}
        if not isinstance(reviewed, list) or not all(isinstance(r, str) and r.lower() in repos for r in reviewed):
            raise ValueError("ci_reviewed_repositories must list exact policy repositories")
        policy = Policy(policy.grants, frozenset(r.lower() for r in reviewed))
    names = slips.get("approvers", [])
    if not isinstance(names, list) or not all(
        isinstance(n, str) and n and n.strip() == n and "*" not in n for n in names
    ):
        raise ValueError("slips.approvers must be a list of exact names")
    owners = frozenset(names)
    if policy.grants is not None:
        granted = frozenset(owner for _, owner, _ in policy.grants)
        owners = owners & granted if "approvers" in slips else granted
    receipt_owner = receipts.get("signer", Config.receipt_signer)
    if not isinstance(receipt_owner, str) or not receipt_owner.strip():
        raise ValueError("receipts.signer must be a nonempty name")
    if {receipt_owner, "warden-proxy"} & owners:
        raise ValueError("receipt signer cannot approve slips")

    cfg = Config(
        algorithm=signing.get("algorithm", Config.algorithm),
        digest=signing.get("digest", Config.digest),
        keys_dir=Path(paths.get("keys_dir", Config.keys_dir)),
        data_dir=Path(paths.get("data_dir", Config.data_dir)),
        default_ttl_seconds=slips.get("default_ttl_seconds", Config.default_ttl_seconds),
        proxy_host=proxy.get("host", Config.proxy_host),
        proxy_port=proxy.get("port", Config.proxy_port),
        upstream=proxy.get("upstream", Config.upstream),
        branch_source=proxy.get("branch_source", Config.branch_source),
        token_env=proxy.get("token_env", Config.token_env),
        receipt_signer=receipts.get("signer", Config.receipt_signer),
        github_app_id=str(app.get("app_id", "")),
        github_installation_id=str(app.get("installation_id", "")),
        github_app_key=Path(app["private_key"]) if app.get("private_key") else None,
        tls_cert=tls_path("tls_cert"),
        tls_key=tls_path("tls_key"),
        ca_file=tls_path("ca_file"),
        policy=policy,
        production=production,
        approvers=owners,
        approval_mode=slips.get("approval_mode", "local"),
        checkpoint=Path(receipts["checkpoint"]) if "checkpoint" in receipts else None,
    )
    if production and (not cfg.github_app_id or not cfg.upstream.startswith("https://")
                       or cfg.approval_mode != "security-key" or not cfg.tls_cert or not cfg.tls_key):
        raise ValueError("production requires a GitHub App, HTTPS, TLS keys and security-key approvals")
    if cfg.approval_mode not in ("local", "ssh", "security-key"):
        raise ValueError("slips.approval_mode must be local, ssh or security-key")
    if (not isinstance(cfg.branch_source, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", cfg.branch_source)
            or {"", ".", ".."} & set(cfg.branch_source.split("/")) or cfg.branch_source.startswith("warden/")):
        raise ValueError("proxy.branch_source must name a trusted branch outside warden/")
    if cfg.github_app_id and not (cfg.github_installation_id and cfg.github_app_key):
        raise ValueError("[proxy.github_app] needs app_id, installation_id and private_key")
    # Fail at load time, not at first use.
    signer.get_signer(cfg.algorithm)
    signer.digest(b"", cfg.digest)
    if not isinstance(cfg.default_ttl_seconds, int) or not 0 < cfg.default_ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"slips.default_ttl_seconds must be 1..{MAX_TTL_SECONDS}")
    return cfg
