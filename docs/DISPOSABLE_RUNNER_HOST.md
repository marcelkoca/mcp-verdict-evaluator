# Disposable Runner Host

Do not provision a runner host until the isolation design has been reviewed and approved.

This page documents the intended setup so provisioning is repeatable when approved.

## Host Requirements

- Fresh VM per evaluation batch.
- No personal accounts.
- No password-manager access.
- No SSH agent forwarding.
- No mounted developer directories.
- No long-lived cloud credentials.
- Docker or Podman installed from the OS package source.
- Outbound network policy selected before target execution.
- Logs exported before host teardown.
- Host destroyed after the batch.

## Baseline Setup

1. Create a fresh VM from a minimal image.
2. Patch the OS.
3. Install Docker or Podman.
4. Create a non-root runner user.
5. Clone this public repository.
6. Run unit tests.
7. Pull only digest-pinned target images.
8. Run evaluator commands from a temporary working directory.
9. Sign artifacts.
10. Export artifacts and logs.
11. Destroy the VM.

## Required Deny List

Block access to:

- cloud metadata endpoints such as `169.254.169.254`;
- private address ranges unless explicitly required;
- local network ranges;
- SSH endpoints;
- arbitrary outbound internet when `network-policy none` or `registry-only` is selected.

## Operator Checklist

- The image reference contains `@sha256:`.
- `docker image inspect` or equivalent confirms the expected digest.
- No host secrets are present in the runner environment.
- `env` output has been reviewed for credentials before target execution.
- Artifact JSON has been scanned for credential-like values.
- Artifact is signed before handoff.
- Host teardown is confirmed.
