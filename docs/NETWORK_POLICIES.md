# Network Policies

The evaluator exposes three network-policy variants. `none` is the default and should be used unless the methodology explicitly needs network access.

## `none`

Docker or Podman receives:

```bash
--network none
```

Use this for normal filesystem behavior tests. Package resolution must happen before the target run on the disposable host.

## `registry-only`

The evaluator requires a pre-provisioned container network name:

```bash
--network-policy registry-only --egress-network-name mcpv-registry-only
```

The evaluator does not create this network. The runner host must enforce it with host firewall rules. The intended policy is:

- allow DNS only through the runner's controlled resolver;
- allow HTTPS only to approved package registries needed by the methodology;
- deny metadata service IPs;
- deny RFC1918/private network ranges;
- deny the public internet by default;
- log denied egress.

If the pre-provisioned network is not supplied, the evaluator refuses to build the command.

## `full`

Full network is a deliberate exception.

```bash
--network-policy full --allow-full-network
```

Use this only for methodologies where live network behavior is the subject of the evaluation. The artifact records the policy so reviewers can treat the result as higher risk.
