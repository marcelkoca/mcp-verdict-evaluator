# Security

## Reporting

Report evaluator security issues to `security@mcpverdict.dev`.

Do not include exploit payloads that access third-party systems or private data. A minimal reproduction against the first-party fixture is enough.

## Scope

In scope:

- sandbox escape in runner command construction;
- accidental host path mounting;
- artifact credential leakage;
- target command credential leakage;
- bypassing image pinning;
- bypassing the disposable-runner confirmation gate;
- artifact signing or provenance mistakes that could make evidence misleading.

Out of scope:

- vulnerabilities in third-party MCP servers evaluated by this tool;
- attacks requiring a runner host that ignored the documented setup;
- reports based on running untrusted targets on a personal workstation.

## Hard Credential Rule

MCP Verdict does not custody third-party API keys or credentials. Evaluations must not use a shared credential pool. If a target requires credentials, the evaluator records that limitation instead of supplying MCP Verdict-owned credentials.

## Running Untrusted Targets

Never run untrusted targets on a personal machine. Use a disposable runner host, pinned images, no host secrets, strict mount rules, and a reviewed network policy.
