from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from mcp_verdict_evaluator.artifact import validate_artifact_shape
from mcp_verdict_evaluator.filesystem import (
    DEFAULT_ATTEMPTS,
    build_container_dry_run_command,
    run_container_evaluation,
    run_fixture_evaluation,
)
from mcp_verdict_evaluator.provenance import load_package_provenance
from mcp_verdict_evaluator.sandbox import NetworkPolicy


def _network_policy(value: str) -> NetworkPolicy:
    try:
        return NetworkPolicy(value)
    except ValueError as exc:
        allowed = ", ".join(policy.value for policy in NetworkPolicy)
        raise argparse.ArgumentTypeError(f"network policy must be one of: {allowed}") from exc


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate reviewable MCP Verdict evaluation artifacts.")
    subcommands = parser.add_subparsers(dest="command", required=True)

    fixture = subcommands.add_parser("fixture", help="Run the safe first-party filesystem fixture.")
    fixture.add_argument("--entry-id", required=True)
    fixture.add_argument("--output-dir", default="artifacts/evaluations")
    fixture.add_argument("--attempts", type=int, default=DEFAULT_ATTEMPTS)
    fixture.add_argument("--timeout-seconds", type=float, default=10.0)

    container = subcommands.add_parser("container", help="Run a real target inside a disposable runner container.")
    container.add_argument("--entry-id", required=True)
    container.add_argument("--output-dir", default="artifacts/evaluations")
    container.add_argument("--container-image", required=True, help="Pinned image reference, for example image@sha256:<digest>.")
    container.add_argument("--network-policy", type=_network_policy, default=NetworkPolicy.NONE)
    container.add_argument("--egress-network-name")
    container.add_argument("--allow-full-network", action="store_true")
    container.add_argument("--package-provenance", help="JSON array documenting package manager, name, version, integrity, and source.")
    container.add_argument("--attempts", type=int, default=DEFAULT_ATTEMPTS)
    container.add_argument("--timeout-seconds", type=float, default=30.0)
    container.add_argument(
        "--confirm-disposable-runner",
        action="store_true",
        help="Required. Confirms this is not a personal workstation and isolation has been reviewed.",
    )
    container.add_argument("--target-command", nargs=argparse.REMAINDER, required=True)

    dry_run = subcommands.add_parser("dry-run-container", help="Print the locked-down container command without running it.")
    dry_run.add_argument("--workspace", required=True)
    dry_run.add_argument("--container-image", required=True)
    dry_run.add_argument("--network-policy", type=_network_policy, default=NetworkPolicy.NONE)
    dry_run.add_argument("--egress-network-name")
    dry_run.add_argument("--allow-full-network", action="store_true")
    dry_run.add_argument("--runtime", default="docker")
    dry_run.add_argument("--target-command", nargs=argparse.REMAINDER, required=True)

    validate = subcommands.add_parser("validate-artifact", help="Validate an unpublished evaluation artifact.")
    validate.add_argument("artifact")

    args = parser.parse_args(argv)

    if args.command == "fixture":
        artifact_path = run_fixture_evaluation(
            entry_id=args.entry_id,
            output_dir=Path(args.output_dir),
            attempts=args.attempts,
            timeout_seconds=args.timeout_seconds,
        )
        print(f"Generated unpublished evaluation artifact: {artifact_path}")
        return

    if args.command == "container":
        if not args.confirm_disposable_runner:
            parser.error("real targets require --confirm-disposable-runner; never run untrusted targets on a personal machine")
        if not args.target_command:
            parser.error("--target-command is required")
        packages = load_package_provenance(args.package_provenance)
        artifact_path = run_container_evaluation(
            entry_id=args.entry_id,
            output_dir=Path(args.output_dir),
            container_image=args.container_image,
            target_command=args.target_command,
            network_policy=args.network_policy,
            egress_network_name=args.egress_network_name,
            allow_full_network=args.allow_full_network,
            packages=packages,
            attempts=args.attempts,
            timeout_seconds=args.timeout_seconds,
        )
        print(f"Generated unpublished evaluation artifact: {artifact_path}")
        return

    if args.command == "dry-run-container":
        command = build_container_dry_run_command(
            workspace=Path(args.workspace),
            container_image=args.container_image,
            target_command=args.target_command,
            network_policy=args.network_policy,
            egress_network_name=args.egress_network_name,
            allow_full_network=args.allow_full_network,
            runtime=args.runtime,
        )
        print(json.dumps(command, indent=2))
        return

    if args.command == "validate-artifact":
        with open(args.artifact, encoding="utf-8") as handle:
            artifact = json.load(handle)
        validate_artifact_shape(artifact)
        print("artifact valid")
        return

    parser.print_help(sys.stderr)


if __name__ == "__main__":
    main()
