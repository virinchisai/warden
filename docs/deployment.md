# Deploy one Warden proxy on Linux

Warden 0.4.0 runs as a single service on one Linux host. Nginx accepts private HTTPS traffic, verifies the loopback upstream over TLS and limits incoming requests. The agent and the human approver each run on a separate machine. One writer owns the receipt log. Use local storage with working file locks, atomic renames and durable sync. Do not share the directory between replicas.

**Before upgrading an existing installation**, follow the [migration procedure](#6-upgrade-from-an-unsigned-installation). The service rejects unsigned state. Never start it against the only copy of your data.

## 1. Prepare the host

Use a reviewed checkout at `/opt/warden`, a system Python 3.12 or 3.13, uv, OpenSSH with security-key signature verification, Nginx and systemd. The service needs a read-only checkout and environment outside user home directories. Build the environment in its final location.

```bash
cd /opt/warden
uv sync --locked --no-dev --extra pq --python /usr/bin/python3
sudo useradd --system --user-group --home-dir /var/lib/warden --shell /usr/sbin/nologin warden
sudo install -d -o root -g warden -m 0750 /etc/warden /etc/warden/keys
sudo install -d -o warden -g warden -m 0700 /var/lib/warden /var/lib/.warden.warden-integrity
sudo install -o root -g warden -m 0640 deploy/warden.toml /etc/warden/warden.toml
```

Edit the installed config. Supply the GitHub App ID, installation ID, repository, approver and trusted branch source. Install the App PEM, server certificate chain, server private key and CA bundle at the indicated paths under `/etc/warden`. The Nginx example expects `ca.pem` for the internal connection. Keep secrets owned by root, readable by group `warden` only. Keep the service out of the agent's account and credentials. Restrict administrative access and backups separately.

Configure a repository installation of a GitHub App on selected repositories. For evaluation, grant only Contents, Pull requests and Issues read plus the standard Metadata read. After CI review, Contents and Pull requests can be raised to write. **Leave Workflows permission off.** Keep branch protection enabled and exclude the App from bypass lists. A token exchange requests a single named repository and the current operation's permission. Warden checks the returned repository's full name and permissions, allowing implicit Metadata read. Unsupported or unscoped responses fail closed. Credentials are cached by repository, permission and level. Slip expiry and revocation are enforced separately. See [installation access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).

### Review CI before enabling writes

The shipped `production = true` configuration is read-only until a repository appears in `proxy.ci_reviewed_repositories`. This records the administrator's decision. Warden cannot inspect runner isolation or prove that an external workflow is safe. Revisit this decision when CI changes.

1. Review every workflow, reusable workflow, build script and external integration triggered by branch creation, pushes or PRs. Agent-controlled source, dependencies and tests can execute even though Warden blocks edits to `.github/`.
2. Run unreviewed changes on disposable runners with read-only permissions, no secrets, no cloud identity tokens, no deployment access and no persisted checkout credentials. Keep privileged jobs off `warden/*` pushes and untrusted PR events. Never execute PR code in a privileged `pull_request_target` job. Avoid privileged consumption of untrusted artifacts or caches.
3. Restrict privileged jobs to reviewed protected refs. Place secrets in protected environments with required reviewers where available. If these safeguards are unavailable, separate privileged CI and keep Warden read-only until isolation is verified. See [GitHub's secure use guide](https://docs.github.com/en/actions/reference/security/secure-use) and [environment protections](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).
4. Reserve `warden/*` branches for this App. Review existing branches and protect the source branch, by default `main`. Require human review before merging. List only validated repositories, for example `ci_reviewed_repositories = ["acme/api"]`, and restart after config changes.

## 2. Define who can approve

Production requires exact `[[policy.grants]]` entries, a GitHub App, TLS, a loopback listener and `slips.approval_mode = "security-key"`. Repository matching ignores case. Issuer names match exactly. Each grant ties repositories, approvers and actions together. Only `read` and `fix` actions can be granted. Warden also applies the `fix` restrictions to custom and previously signed write slips. A receipt signer can never authorize an agent.

The human generates a dedicated OpenSSH security key on their own workstation, with a hardware authenticator that supports user verification. Check [OpenSSH's security key options](https://man.openbsd.org/ssh-keygen.1#FIDO_AUTHENTICATOR) for compatible devices. Use the same Warden version on both machines.

```bash
ssh-keygen -t ed25519-sk -O verify-required -f ~/.ssh/warden-approval
ssh-keygen -lf ~/.ssh/warden-approval.pub
```

Only the public `.pub` file goes to the administrator. Authenticate the approver, confirm the fingerprint over an independent channel and check device provenance during enrollment. The verifier checks OpenSSH's user verification flag. Warden does not perform device attestation. Keep the key handle and authenticator with the approver.

On the workstation, create a private `approver.toml` with `[slips]`, `approval_mode = "security-key"` and `approvers = ["alice@example.com"]`. Copy the reviewed `[[policy.grants]]` blocks as well. The workstation needs no service, App, TLS or receipt-signing secrets. The proxy rechecks its own policy on import and on each action.

## 3. Initialize and start

On the service host, an administrator provisions the receipt key and enrolls the approver. Run key setup once per identity. Make each new key file root-owned and readable by the service group. Keep both the directory and all public keys read-only to the service.

```bash
sudo /opt/warden/.venv/bin/warden --config /etc/warden/warden.toml key new --owner warden-proxy
sudo /opt/warden/.venv/bin/warden --config /etc/warden/warden.toml key enroll \
  --owner alice@example.com --public-key /secure/warden-approval.pub
sudo find /etc/warden/keys -type f -exec chown root:warden {} +
sudo find /etc/warden/keys -type f -exec chmod 0640 {} +
```

Install the private HTTPS endpoint. Edit `deploy/warden.nginx.conf` in a staging copy before installation. Set a specific private address separate from the loopback listener, the expected certificate DNS name, and the agent and monitor addresses. Include the file under Nginx's `http` block. Limit inbound traffic with a firewall as well. Protect Nginx's error logs and temporary body storage. The sample disables retries of writes.

```bash
sudo install -m 0644 deploy/warden.nginx.conf /etc/nginx/conf.d/warden.conf
sudo nginx -t
sudo systemctl reload nginx
sudo install -m 0644 deploy/warden.service /etc/systemd/system/warden.service
sudo systemd-analyze verify /etc/systemd/system/warden.service
sudo systemctl daemon-reload
```

Use a trusted operator shell. The following helper runs the reviewed CLI under the service identity. Store each generated agent token in a separate secret store. The monitor needs no slip.

```bash
warden_admin() {
  sudo -u warden /opt/warden/.venv/bin/warden --config /etc/warden/warden.toml "$@"
}
warden_admin agent add pilot-agent
warden_admin agent add monitor
sudo systemctl enable --now warden
sudo systemctl status warden --no-pager
```

On the agent, supply `WARDEN_AGENT_TOKEN` from its secret store. Remove GitHub logins, keys, tokens, credential helpers and other GitHub tools. Restrict egress so only the gateway can reach GitHub. Use a public copy of the CA bundle for private issuers. Configure the second command in the MCP client.

```bash
warden doctor --no-default-paths --proxy-host warden.example.com --ca-file /etc/warden/ca.pem
warden mcp --proxy-host warden.example.com --ca-file /etc/warden/ca.pem
```

### Approve a request

Start with a `read` request. Transfer the files between machines over an authenticated channel. Pick fresh paths for each request. Keep agent-supplied text separate from trusted instructions.

```bash
# Proxy operator
warden_admin slip requests
warden_admin slip export-request "$REQUEST_ID" --out /var/lib/warden/request.json

# Approver workstation, after receiving request.json
warden --config approver.toml slip sign request.json --issuer alice@example.com \
  --ssh-key ~/.ssh/warden-approval --out approval.json

# Proxy operator, after receiving approval.json
warden_admin slip import /var/lib/warden/approval.json
```

Review the displayed identity, repository, actions, denies, expiry and reason before confirming and using the authenticator. A signature binds the complete pending request and exact scope. Time starts at signing. Import rejects a changed request, disabled agent, untrusted signature, expiry or replay of a decided request. A new approval supersedes older slips. To change the scope, deny the pending request and request a corrected one.

Read a file and check for the decision and linked GitHub result in `warden_admin receipts list`. A successful health response alone cannot establish that the GitHub installation is valid. In an isolated test repository, complete the [release checks](#7-release-checks) before enabling production writes.

## 4. Monitor and respond

Probe from an isolated monitor with `WARDEN_MONITOR_TOKEN` set in its secret store. Avoid shell tracing. The header goes through standard input.

```bash
printf 'Authorization: Bearer %s\n' "$WARDEN_MONITOR_TOKEN" | \
  curl --max-time 5 --fail --silent --show-error --cacert /etc/warden/ca.pem \
    -H @- https://warden.example.com:8787/_warden/health
```

Expect HTTP 200 and `{"status": "ready"}`. This checks token authentication, state integrity and local write permissions. It does not probe GitHub, measure free space or prove that the next disk write will succeed. Alert on HTTP 401, 503, timeouts, low disk space and TLS expiry. Check `journalctl -u warden` with restricted access. Verify the signed log separately.

- **Tripwire or receipt write failure** — The gateway stops forwarding. Isolate it, repair storage, verify receipts and restart. A crash or a latched failure leaves `revocations.running` in the protected integrity directory. On restart Warden invalidates grants issued through the recovery second before accepting calls. Reapprove only after that second. A clean service stop drains pending calls and preserves valid grants.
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

1. Block incoming agent traffic and pause operators. Stop the service cleanly. Export the latest checkpoint, then take an encrypted, access-controlled snapshot of `/var/lib/warden`, `/var/lib/.warden.warden-integrity` and `/etc/warden`, including keys, public key history and configuration. Retain the exact release and lockfile.
2. Restore into an isolated host with the service stopped. Preserve owners, modes, revocations and any recovery marker. Compare to the latest independent checkpoint before allowing traffic. If verification fails, quarantine the copy and investigate instead of deleting the checkpoint or repairing the log in place.
3. A backup can predate agent disables or revocations. Keep the host isolated until newer revocations have been reconciled. Disable restored agents, rotate their tokens and issue fresh approvals only after reviewing outstanding access. Rotate App and TLS keys if exposed.
4. Start the service, run the health probe and test a read-only slip. For a rollback, restore the matching release and a consistent, verified state snapshot. Preserve newer audit evidence independently.

## 6. Upgrade from an unsigned installation

The proxy no longer accepts `X-Warden-Slip` or `X-Warden-Agent`. Send one registered agent bearer token. A standalone `slip issue` creates an inspectable signed document in local mode. It cannot be presented as an HTTP credential. Use the request and approval flow for agent work.

1. Quiesce the old service. With its original CLI, export and independently retain verified receipts and the checkpoint. Record disabled identities and revocations. Preserve encrypted backups of the complete installation. Investigate any unexplained mismatch first.
2. Provision a **fresh state directory and matching integrity directory** on a clean host. Keep the old state offline. Existing unsigned agent and revocation files are rejected. Never erase the old records to restart a service or copy unverified records into the new store. Keep the previous audit chain and checkpoint as a separate epoch.
3. Review permissions with each repository owner. Enroll trusted keys, register only enabled agents with new tokens and collect new approvals. Do not import pending requests, previous tokens or active slips. Retire old GitHub credentials when cutting over.
4. The local example uses `slips.approvers` to identify trusted humans. If both an approver list and organization policy exist, both must allow the issuer. The production sample requires hardware-backed approval. `approval_mode = "ssh"` supports separate software keys for staging. `local` trusts the operator's local signing keys.
5. Update integrations. Write requests with bodies require JSON. Create branches from the exact trusted source head with `contents:branch`. `contents:tag` is a separate permission, denied by `fix` without revocation. The proxy refuses indirect ref updates and writes with unknown file paths. Use individual Contents API writes to make changes. Write integrations should handle a blocked request without retrying.

### Trust and recovery boundaries

Warden authenticates the complete agent registry and revocation history with separate tags and a private key in a sibling directory named `.<data-directory-name>.warden-integrity`. For the sample that means `/var/lib/.warden.warden-integrity`. Protect this directory independently of the writable data path. Each tag commits to the latest snapshot. Alteration, missing records, or a previous version of one file causes a failure. An interrupted two-file update can require a consistent restore. Never generate fresh tags over suspect data. Keep both directories on local filesystems and back them up together while stopped.

A privileged operator who controls the service, both state locations, the root-owned trust store or the App credentials remains trusted. Simultaneous rollback of all local state requires external evidence to detect. Restrict shell access, preserve independent checkpoints and reconcile revocations after a restore. No receipt can establish what happened outside the proxy.

## 7. Release checks

Use a disposable repository with no privileged CI credentials. Record the deployed commit, host configuration, approver key fingerprint, signing method, run time and evidence checkpoint.

- [ ] Verify the unit, Nginx config and certificate chain. Verify 401 without a token, 200 with the monitor and rejection for an untrusted CA.
- [ ] Use the real hardware key. Verify a read-only request succeeds end to end. Confirm a changed request, a replay and a software-only key all fail.
- [ ] Confirm the App can read the selected repo and that another repo is denied. Verify the actual GitHub result in a signed receipt. A token with unexpected permissions must fail before forwarding.
- [ ] Review CI isolation and enable only the test repository. Open a fix PR. A protected-path write and a merge attempt must each be denied under separate fresh approvals. Confirm the next read also fails, the protected branch stays unchanged and no privileged workflow ran.
- [ ] Capture and independently verify an evidence bundle. Restart the service, rotate a test agent token, exercise the kill switch and restore a stopped snapshot into an isolated environment. Reconcile all access changes.
- [ ] Test the deployment at expected traffic and log sizes. Measure queueing, memory, disk latency and recovery time. The built-in loopback listener has 32 worker slots, a 10 MiB request limit and a 16 MiB upstream response limit. Tune the external traffic policy to stay within those bounds.
