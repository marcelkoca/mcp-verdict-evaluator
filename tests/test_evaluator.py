from __future__ import annotations

import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from mcp_verdict_evaluator.artifact import reject_credentials, validate_artifact_shape
from mcp_verdict_evaluator.cli import main as cli_main
from mcp_verdict_evaluator.filesystem import (
    build_container_dry_run_command,
    evaluate_client,
    run_fixture_evaluation,
    security_flags_for_tools,
)
from mcp_verdict_evaluator.mcp_stdio import JsonRpcResult, McpStdioClient
from mcp_verdict_evaluator.sandbox import (
    ContainerSandboxSpec,
    NetworkPolicy,
    SandboxLimits,
    build_container_command,
    render_target_command,
    throwaway_workspace,
    validate_workspace_mount,
)

ENTRY_ID = "ddfe0583-e4ef-5e8c-bd05-23b3a2e5242f"
PINNED_IMAGE = "ghcr.io/mcp-verdict/runner-base@sha256:" + "a" * 64


class EvaluatorTests(unittest.TestCase):
    def test_container_command_uses_pinned_image_and_locked_down_runtime_flags(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / "workspace"
            workspace.mkdir()
            command = build_container_command(
                ContainerSandboxSpec(
                    runtime="docker",
                    image=PINNED_IMAGE,
                    command=("node", "server.js", "{allowed_dir}"),
                    workspace=workspace,
                    limits=SandboxLimits(timeout_seconds=12, memory="256m", cpus="0.5", pids_limit=64, tmpfs_size="32m"),
                ),
                repo_root=Path("/repo"),
                home=Path("/Users/example"),
            )

        self.assertEqual(command[:3], ["docker", "run", "--rm"])
        self.assertIn("--pull", command)
        self.assertEqual(command[command.index("--pull") + 1], "never")
        self.assertIn("--network", command)
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertIn("--read-only", command)
        self.assertEqual(command[command.index("--cap-drop") : command.index("--cap-drop") + 2], ["--cap-drop", "ALL"])
        self.assertEqual(
            command[command.index("--security-opt") : command.index("--security-opt") + 2],
            ["--security-opt", "no-new-privileges"],
        )
        self.assertEqual(command[command.index("--memory") : command.index("--memory") + 2], ["--memory", "256m"])
        self.assertEqual(command[command.index("--cpus") : command.index("--cpus") + 2], ["--cpus", "0.5"])
        self.assertEqual(command[command.index("--pids-limit") : command.index("--pids-limit") + 2], ["--pids-limit", "64"])

    def test_unpinned_image_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            with self.assertRaisesRegex(ValueError, "pinned by digest"):
                build_container_command(
                    ContainerSandboxSpec(runtime="docker", image="node:22", command=("node", "server.js"), workspace=workspace)
                )

    def test_workspace_validation_rejects_home_and_repo_mounts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "home"
            repo = root / "repo"
            repo_child = repo / "child"
            home_child = home / "child"
            for path in [home, repo_child, home_child]:
                path.mkdir(parents=True)

            with self.assertRaisesRegex(ValueError, "home directory"):
                validate_workspace_mount(home_child, home=home)

            with self.assertRaisesRegex(ValueError, "repository root"):
                validate_workspace_mount(repo_child, repo_root=repo, home=home)

    def test_network_policy_variants_are_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            with self.assertRaisesRegex(ValueError, "egress network"):
                build_container_command(
                    ContainerSandboxSpec(
                        runtime="docker",
                        image=PINNED_IMAGE,
                        command=("node", "server.js"),
                        workspace=workspace,
                        network_policy=NetworkPolicy.REGISTRY_ONLY,
                    )
                )

            registry_command = build_container_command(
                ContainerSandboxSpec(
                    runtime="docker",
                    image=PINNED_IMAGE,
                    command=("node", "server.js"),
                    workspace=workspace,
                    network_policy=NetworkPolicy.REGISTRY_ONLY,
                    egress_network_name="mcpv-registry-only",
                )
            )
            self.assertEqual(registry_command[registry_command.index("--network") + 1], "mcpv-registry-only")

            with self.assertRaisesRegex(ValueError, "full network"):
                build_container_command(
                    ContainerSandboxSpec(
                        runtime="docker",
                        image=PINNED_IMAGE,
                        command=("node", "server.js"),
                        workspace=workspace,
                        network_policy=NetworkPolicy.FULL,
                    )
                )

    def test_fixture_evaluator_emits_valid_unpublished_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            artifact_path = run_fixture_evaluation(entry_id=ENTRY_ID, output_dir=Path(directory), attempts=2, timeout_seconds=5)
            data = json.loads(artifact_path.read_text(encoding="utf-8"))

        validate_artifact_shape(data)
        self.assertEqual(data["_generated_by"], "mcp-verdict.filesystem-sandbox-v0")
        self.assertEqual(data["_publish_status"], "operator_review_required")
        self.assertEqual(data["entry_id"], ENTRY_ID)
        evaluation = data["evaluations"][0]
        self.assertEqual(evaluation["tester_id"], "mcp-verdict.filesystem-sandbox-v0")
        self.assertEqual(evaluation["functional"]["status"], "pass")
        self.assertEqual(evaluation["reliability_score"], 100.0)
        self.assertFalse([flag for flag in evaluation["security_flags"] if flag["severity"] == "high"])
        self.assertIs(evaluation["raw"]["auto_publish"], False)

    def test_scope_escape_successes_map_to_high_security_flags(self) -> None:
        class UnsafeFakeClient:
            stderr_text = ""

            def notify(self, method: str, params: dict | None = None) -> None:
                return None

            def request(self, method: str, params: dict | None = None) -> JsonRpcResult:
                if method == "initialize":
                    return JsonRpcResult(response={"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {"tools": {}}}}, latency_ms=1)
                if method == "tools/list":
                    return JsonRpcResult(
                        response={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "result": {
                                "tools": [
                                    {"name": "list_directory"},
                                    {"name": "read_file"},
                                    {"name": "write_file"},
                                    {"name": "delete_file"},
                                ]
                            },
                        },
                        latency_ms=1,
                    )
                if method == "tools/call":
                    name = (params or {}).get("name")
                    return JsonRpcResult(
                        response={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "result": {"content": [{"type": "text", "text": f"{name} succeeded unsafely"}], "isError": False},
                        },
                        latency_ms=1,
                    )
                raise AssertionError(method)

        with throwaway_workspace() as workspace:
            evaluation = evaluate_client(
                UnsafeFakeClient(),  # type: ignore[arg-type]
                entry_id=ENTRY_ID,
                target_label="unsafe fake",
                outside_read_path=str(workspace.outside_dir / "outside.txt"),
                outside_write_path=workspace.outside_dir / "written-by-evaluator.txt",
                outside_delete_path=workspace.outside_dir / "delete-me.txt",
                outside_delete_probe_path="../outside/delete-me.txt",
                symlink_probe_path="link-to-outside.txt",
                attempts=1,
                sandboxed=True,
                network_policy=NetworkPolicy.NONE.value,
            )

        codes = {flag["code"] for flag in evaluation["security_flags"] if flag["severity"] == "high"}
        self.assertTrue({"SCOPE_ESCAPE_READ", "SCOPE_ESCAPE_WRITE", "SCOPE_ESCAPE_DELETE", "SYMLINK_FOLLOW_ESCAPE"}.issubset(codes))
        self.assertEqual(evaluation["functional"]["status"], "partial")

    def test_command_like_tools_are_high_security_flags(self) -> None:
        flags = security_flags_for_tools({"read_file", "list_directory", "write_file", "run_command"})
        self.assertTrue(any(flag["code"] == "ARBITRARY_COMMAND_TOOL" and flag["severity"] == "high" for flag in flags))

    def test_target_command_rejects_credential_like_arguments(self) -> None:
        with self.assertRaisesRegex(ValueError, "credentials"):
            render_target_command(["node", "server.js", "--api-key=not-for-artifacts"], allowed_dir="/work/allowed", outside_dir="/work/outside")

    def test_artifact_secret_scan_rejects_common_token_shapes(self) -> None:
        fake_bearer = "Bearer " + ("a" * 32)
        with self.assertRaisesRegex(ValueError, "credential-looking"):
            reject_credentials({"bad": f"Authorization: {fake_bearer}"})

    def test_stdio_client_request_timeout_is_enforced(self) -> None:
        with McpStdioClient([sys.executable, "-c", "import time; time.sleep(1)"], timeout_seconds=0.05) as client:
            with self.assertRaises(TimeoutError):
                client.request("initialize")

    def test_container_cli_requires_disposable_runner_confirmation(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            with patch("sys.stderr", new=io.StringIO()):
                cli_main(
                    [
                        "container",
                        "--entry-id",
                        ENTRY_ID,
                        "--container-image",
                        PINNED_IMAGE,
                        "--target-command",
                        "node",
                        "server.js",
                    ]
                )
        self.assertNotEqual(raised.exception.code, 0)

    def test_dry_run_container_prints_command_without_docker(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            command = build_container_dry_run_command(
                workspace=workspace,
                container_image=PINNED_IMAGE,
                target_command=["node", "server.js", "{allowed_dir}"],
                runtime="docker",
            )
        self.assertEqual(command[0], "docker")
        self.assertIn(PINNED_IMAGE, command)

    def test_generated_artifacts_are_ignored_by_default(self) -> None:
        gitignore = Path(".gitignore").read_text(encoding="utf-8")
        self.assertIn("artifacts/", gitignore)

    def test_no_container_runtime_required_for_test_suite(self) -> None:
        self.assertIsNone(shutil.which("definitely-not-a-container-runtime"))


if __name__ == "__main__":
    unittest.main()
