# Warden for platform and security teams

Warden is a public, MIT-licensed permission gateway for coding agents using GitHub REST. The evaluation question is whether a team can let an agent prepare a pull request, limit its authority to that task and independently check the result.

## What to evaluate

- A human reviews the agent, repository, requested operations, restrictions and expiry. The reference deployment verifies an off-host OpenSSH security-key signature.
- The agent authenticates with a Warden token. Only the isolated service holds the GitHub App key. Each installation token is limited to the repository and permission needed for an operation.
- A fix can start a branch from a trusted source, update files through the Contents API and open a PR. An attempted merge or protected write revokes the agent's outstanding slips.
- The operator can verify signed decisions, GitHub results and evidence checkpoints, disable an agent and reconcile access after a restart.

## Evidence and limits

Start with the [offline walkthrough](../README.md#three-minute-evaluation). It uses a simulated repository. The [checks workflow](../.github/workflows/checks.yml) exercises the locked suite on Python 3.12 and 3.13. The [release checklist](deployment.md#7-release-checks) covers the real App, hardware approval, CI, traffic and recovery tests required on a target installation.

The current design uses a single Linux gateway and one receipt writer. Agents need credential isolation, and repositories need independent CI controls before allowing writes. Git transport, GraphQL and multiple writable replicas are outside this deployment model. Keep GitHub review requirements and branch protection enabled.
