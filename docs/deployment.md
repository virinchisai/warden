# Deploy one Warden proxy on Linux

This reference deployment uses a dedicated host, a single systemd service and a private HTTPS endpoint. Keep the agent on another host. Use a local filesystem for state. Warden depends on file locks, atomic renames and one receipt writer. Running several replicas against shared storage is unsupported.

## 1. Prepare the host

Use a reviewed checkout in `/opt/warden`, Python 3.12 or 3.13 installed system-wide, and uv. Build the virtual environment in its final location. Keep the checkout and environment read-only to the service. A Python interpreter under a user's home will be hidden by `ProtectHome`.

```bash
cd /opt/warden
uv sync --locked --no-dev --extra pq --python /usr/bin/python3
sudo useradd --system --user-group --home-dir /var/lib/warden --shell /usr/sbin/nologin warden
sudo install -d -o root -g warden -m 0750 /etc/warden
sudo install -d -o warden -g warden -m 0700 /etc/warden/keys /var/lib/warden
sudo install -o root -g warden -m 0640 deploy/warden.toml /etc/warden/warden.toml
```

Install the GitHub App PEM key, TLS certificate chain and TLS private key at the paths in the config. Make them accessible only to root and the service group. Never put these files in the checkout. Set the private bind address, DNS certificate name, App ID, installation ID, repository and human approver for your pilot.

Install the GitHub App only on the pilot repository. The sample grants support `read` and `fix`. For both, configure Contents and Pull requests read/write, Issues read, and GitHub's default Metadata read. Omit unneeded permissions for narrower policies. See [GitHub App endpoint permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps). Keep branch protection enabled and leave the app off bypass lists.

## 2. Define who can approve

Each `[[policy.grants]]` entry permits the listed approvers to grant the listed actions on those exact repositories. Multiple entries add combinations. With policy enabled, every other combination is denied. Repository names are case insensitive. Issuer names match exactly. Wildcards are rejected. `[policy]` with `grants = []` blocks all actions. Omitting policy retains the original slip-only behavior.

The CLI checks every requested permission before signing. The proxy also checks the current policy on each call, including calls using older slips. Restart after changing policy. A slip can narrow a grant further, for example with the `fix` branch restriction. Organization grants constrain actions and repositories. Branch restrictions still depend on the slip and GitHub rulesets.

The example uses one trusted operator account. Anyone able to run arbitrary commands as that account can select any local signing key. Protect operator access and keep the approver key outside the running service's view when possible. For example, add a systemd `InaccessiblePaths=` rule for each human's private `.key` file, retaining the public key for verification.

## 3. Initialize and start

Run these commands in a trusted operator shell. Save the agent tokens directly to separate secret stores. Each is printed once. The monitor needs no approved slip.

```bash
warden_admin() {
  sudo -u warden /opt/warden/.venv/bin/warden --config /etc/warden/warden.toml "$@"
}
warden_admin key new --owner alice@example.com
warden_admin key new --owner warden-proxy
warden_admin agent add pilot-agent
warden_admin agent add monitor
sudo install -m 0644 deploy/warden.service /etc/systemd/system/warden.service
sudo systemd-analyze verify /etc/systemd/system/warden.service
sudo systemctl daemon-reload
sudo systemctl enable --now warden
sudo systemctl status warden --no-pager
```

Restrict inbound TCP 8787 to the agent and monitor. Allow the gateway to contact GitHub. Remove other GitHub credentials from the agent and restrict its direct access to GitHub. On the agent, use the public CA bundle for a private issuer. Omit `--ca-file` if the system already trusts the issuer.

```bash
warden doctor --no-default-paths --proxy-host warden.example.com --ca-file /etc/warden/ca.pem
warden mcp --proxy-host warden.example.com --ca-file /etc/warden/ca.pem
```

Run the second command through the agent's MCP client. Request a read slip for the pilot repo. Review with `warden_admin slip requests`, approve that request and read one file. Confirm an allow and its linked HTTP result appear in `warden_admin receipts list`.

## 4. Monitor and respond

Probe from an isolated monitor with `WARDEN_MONITOR_TOKEN` set in its secret store. Avoid shell tracing. The header goes through standard input.

```bash
printf 'Authorization: Bearer %s\n' "$WARDEN_MONITOR_TOKEN" | \
  curl --max-time 5 --fail --silent --show-error --cacert /etc/warden/ca.pem \
    -H @- https://warden.example.com:8787/_warden/health
```

Expect HTTP 200 and `{"status": "ready"}`. This checks token authentication, revocation readability and local write permissions. It does not probe GitHub, measure free space or prove that the next disk write will succeed. Alert on HTTP 401, 503, timeouts, low disk space and TLS expiry. Check `journalctl -u warden` with restricted access. Verify the signed log separately.

- **Tripwire or receipt write failure** — The gateway stops forwarding. Isolate it, repair storage, verify receipts and restart. A crash or a latched failure leaves `revocations.running`. On restart Warden invalidates grants issued through the recovery second before accepting calls. Reapprove only after that second. A clean service stop drains pending calls and preserves valid grants.
- **Incomplete kill switch** — If `agent disable` fails, isolate the agent immediately. Repeat disable after repairing storage. Re-enabling is blocked when the disabled record exists without its durable cutoff.
- **Uncertain GitHub result** — Check GitHub before retrying a write. A timeout or a missing result can mean a write completed. See `receipts list --decision result --json` for the linked decision hash, status and GitHub request ID when available.

## 5. Checkpoint, back up and recover

Use new filenames on every export. The checkpoint must reach an independent, access-controlled store through a trusted channel. Mount the archive paths and allow operator writes before running this example.

```bash
stamp=$(date -u +%Y%m%dT%H%M%SZ)
warden_admin receipts export --out "/archive/$stamp.json" --checkpoint-out "/independent/$stamp.json"
warden receipts verify-bundle "/archive/$stamp.json" --checkpoint "/independent/$stamp.json"
warden_admin receipts verify --checkpoint "/independent/$stamp.json"
```

The first command needs a nonempty full log. Filtered exports are for inspection. The offline verifier pins the whole bundle, including the public keys, against the trusted digest and rechecks receipt signatures and order. Export metadata describes operator state at export time. An attacker who can replace both files can replace the evidence. Only the anchored prefix is protected from tail deletion. Schedule exports after significant changes and before backups. Mount the latest trusted checkpoint read-only and set `receipts.checkpoint` to verify it on startup.

1. Block incoming agent traffic and pause operators. Stop the service cleanly. Export the latest checkpoint, then take an encrypted, access-controlled snapshot of `/var/lib/warden` and `/etc/warden`, including keys, public key history and configuration. Retain the exact release and lockfile.
2. Restore into an isolated host with the service stopped. Preserve owners, modes, revocations and any recovery marker. Compare to the latest independent checkpoint before allowing traffic. If verification fails, quarantine the copy and investigate instead of deleting the checkpoint or repairing the log in place.
3. A backup can predate agent disables or revocations. Keep the host isolated until newer revocations have been reconciled. Disable restored agents, rotate their tokens and issue fresh approvals only after reviewing outstanding access. Rotate App and TLS keys if exposed.
4. Start the service, run the health probe and test a read-only slip. For a rollback, restore the matching release and a consistent, verified state snapshot. Preserve newer audit evidence independently.
