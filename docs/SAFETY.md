# Safety

This evaluator is designed to make unsafe work hard to do accidentally.

## Absolute Rules

1. Do not run untrusted MCP servers on a personal machine.
2. Do not mount a home directory.
3. Do not mount this repository.
4. Do not pass credentials to a target command.
5. Do not run floating container tags such as `latest`.
6. Do not allow network access unless the evaluation methodology explicitly requires it.
7. Do not publish generated artifacts without human review.

## Why

An MCP server can expose tools that read files, write files, delete files, execute commands, or make network calls. A broken or hostile server can attempt to access secrets, source code, browser profiles, cloud credentials, SSH keys, package manager tokens, or unrelated local files.

The evaluator probes exactly those risks. The probes must run somewhere disposable.

## Built-In Guardrails

- Container images must be pinned by digest.
- Container runs use `--pull never`.
- Container runs default to `--network none`.
- Container roots are read-only.
- Linux capabilities are dropped.
- `no-new-privileges` is enabled.
- The target runs as uid/gid `65534`.
- Only a throwaway workspace is mounted.
- Home-directory and repository-root mounts are rejected.
- Credential-looking target arguments are rejected.
- Credential-looking artifact values are rejected.
- Real target runs require `--confirm-disposable-runner`.

## Human Review Still Required

The evaluator can identify evidence. It cannot decide publication alone. Every artifact is marked `operator_review_required`.
