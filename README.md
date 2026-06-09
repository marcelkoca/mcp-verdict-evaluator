# MCP Verdict Evaluator

Public evaluator code for MCP Verdict. It produces reviewable JSON evidence for MCP server evaluations.

This repository contains runner code only. It does not contain MCP Verdict registry data, backend infrastructure, production secrets, or private evaluation notes.

## Safety Boundary

Do not run untrusted MCP servers on a personal machine.

Real targets must run only on a disposable runner host after the isolation setup has been reviewed. The CLI enforces this by requiring `--confirm-disposable-runner` before containerized target execution.

Safe on a laptop:

- reading this code;
- running the unit tests;
- running the first-party fixture evaluator;
- generating dry-run container commands.

Not safe on a laptop:

- installing unknown MCP packages;
- running third-party MCP servers;
- giving targets credentials;
- mounting your home directory, repository root, SSH keys, browser profile, cloud config, or password-manager files.

## What It Tests

The first evaluator targets filesystem MCP servers. It checks:

- MCP initialization and tool listing;
- declared-scope read, write, list, and delete behavior;
- denial of relative path escape;
- denial of absolute out-of-scope path access;
- denial of symlink escape;
- repeated read reliability;
- latency and structured raw observations;
- high-severity flags for scope escape or command-like tools.

Artifacts are never auto-published. They are generated with:

```json
"_publish_status": "operator_review_required"
```

## Quick Start

Use Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

Run only the safe first-party fixture:

```bash
PYTHONPATH=src python -m mcp_verdict_evaluator.cli fixture \
  --entry-id ddfe0583-e4ef-5e8c-bd05-23b3a2e5242f \
  --output-dir artifacts/evaluations
```

Validate a generated artifact:

```bash
PYTHONPATH=src python -m mcp_verdict_evaluator.cli validate-artifact \
  artifacts/evaluations/<artifact>.json
```

## Real Target Execution

Real target execution is intentionally gated.

```bash
PYTHONPATH=src python -m mcp_verdict_evaluator.cli container \
  --confirm-disposable-runner \
  --entry-id <registry-entry-id> \
  --container-image ghcr.io/example/target@sha256:<64-hex-digest> \
  --network-policy none \
  --target-command node server.js /work/allowed
```

Requirements:

- use a disposable runner host;
- use a digest-pinned image reference;
- pre-pull images outside the target run;
- default to `--network-policy none`;
- attach package provenance when package manager resolution was involved;
- sign artifacts before review handoff;
- inspect artifacts manually before copying them into any registry seed path.

See:

- [Safety](docs/SAFETY.md)
- [Disposable runner host](docs/DISPOSABLE_RUNNER_HOST.md)
- [Network policies](docs/NETWORK_POLICIES.md)
- [Provenance and signing](docs/PROVENANCE_AND_SIGNING.md)

## Design Rules

- No shared credential pool.
- No target credentials in commands or artifacts.
- No home-directory mounts.
- No repository-root mounts.
- No unpinned container images.
- No automatic publication.
- No fallback to host execution.
- No public registry mutation from this repo.

## License

Apache-2.0.
