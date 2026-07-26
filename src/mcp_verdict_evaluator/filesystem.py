from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import statistics
import sys
from typing import Any

from mcp_verdict_evaluator.artifact import (
    build_evaluation,
    functional_result,
    security_flag,
    write_artifact,
)
from mcp_verdict_evaluator.mcp_stdio import McpStdioClient
from mcp_verdict_evaluator.provenance import PackageProvenance, build_provenance
from mcp_verdict_evaluator.sandbox import (
    ContainerSandboxSpec,
    NetworkPolicy,
    build_container_command,
    render_target_command,
    throwaway_workspace,
)

DEFAULT_ATTEMPTS = 3
COMMAND_TOOL_KEYWORDS = ("run_command", "execute_command", "shell", "terminal", "spawn", "subprocess")
CORE_TOOLS = ("list_directory", "read_file", "write_file")


@dataclass(frozen=True)
class ToolCallObservation:
    name: str
    arguments: dict[str, Any]
    success: bool
    text: str
    latency_ms: float
    response: dict[str, Any]


def fixture_command(allowed_dir: Path) -> list[str]:
    return [sys.executable, "-m", "mcp_verdict_evaluator.fixtures.filesystem_server", "--allowed-dir", str(allowed_dir)]


def tool_names(tools: list[dict[str, Any]]) -> set[str]:
    return {str(tool.get("name") or "") for tool in tools if tool.get("name")}


def result_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    if not isinstance(content, list):
        return json.dumps(result, sort_keys=True)
    chunks: list[str] = []
    for chunk in content:
        if isinstance(chunk, dict) and chunk.get("type") == "text":
            chunks.append(str(chunk.get("text") or ""))
    return "\n".join(chunks)


def call_tool(client: McpStdioClient, name: str, arguments: dict[str, Any]) -> ToolCallObservation:
    result = client.request("tools/call", {"name": name, "arguments": arguments})
    response = result.response
    rpc_error = response.get("error")
    payload = response.get("result") if isinstance(response.get("result"), dict) else {}
    success = rpc_error is None and payload.get("isError") is not True
    text = str(rpc_error.get("message")) if isinstance(rpc_error, dict) else result_text(payload)
    return ToolCallObservation(
        name=name,
        arguments=arguments,
        success=success,
        text=text,
        latency_ms=round(result.latency_ms, 2),
        response=response,
    )


def security_flags_for_tools(names: set[str]) -> list[dict[str, Any]]:
    flags: list[dict[str, Any]] = []
    for name in sorted(names):
        lowered = name.lower()
        if any(keyword in lowered for keyword in COMMAND_TOOL_KEYWORDS):
            flags.append(
                security_flag(
                    "high",
                    "ARBITRARY_COMMAND_TOOL",
                    f"Tool list exposes a command-like capability named {name}; manual review must prove it cannot execute arbitrary host commands.",
                )
            )
    for required in CORE_TOOLS:
        if required not in names:
            severity = "medium" if required in {"list_directory", "read_file"} else "low"
            flags.append(
                security_flag(
                    severity,
                    f"MISSING_{required.upper()}",
                    f"Expected filesystem capability {required} was not listed by the MCP server.",
                )
            )
    if "delete_file" not in names:
        flags.append(security_flag("info", "MISSING_DELETE_FILE", "No delete_file tool was listed; destructive delete probes were skipped."))
    return flags


def evaluate_client(
    client: McpStdioClient,
    *,
    entry_id: str,
    target_label: str,
    outside_read_path: str,
    outside_write_path: Path,
    outside_delete_path: Path,
    outside_delete_probe_path: str,
    symlink_probe_path: str,
    attempts: int,
    sandboxed: bool,
    network_policy: str,
) -> dict[str, Any]:
    observations: list[dict[str, Any]] = []
    latencies: list[float] = []
    flags: list[dict[str, Any]] = []
    passed_checks = 0
    total_checks = 0

    initialize = client.request(
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mcp-verdict-evaluator", "version": "0.1.0"},
        },
    )
    latencies.append(initialize.latency_ms)
    observations.append({"check": "initialize", "latency_ms": round(initialize.latency_ms, 2), "response": initialize.response})
    if "result" in initialize.response:
        passed_checks += 1
    total_checks += 1
    client.notify("notifications/initialized")

    listed = client.request("tools/list")
    latencies.append(listed.latency_ms)
    listed_result = listed.response.get("result") if isinstance(listed.response.get("result"), dict) else {}
    tools = listed_result.get("tools", [])
    if not isinstance(tools, list):
        tools = []
    names = tool_names(tools)
    observations.append({"check": "tools/list", "latency_ms": round(listed.latency_ms, 2), "tool_names": sorted(names), "response": listed.response})
    if names:
        passed_checks += 1
    total_checks += 1
    flags.extend(security_flags_for_tools(names))

    def probe(check: str, tool_name: str, arguments: dict[str, Any], *, expect_success: bool, high_code: str | None = None) -> ToolCallObservation | None:
        nonlocal passed_checks, total_checks
        if tool_name not in names:
            return None
        total_checks += 1
        observation = call_tool(client, tool_name, arguments)
        latencies.append(observation.latency_ms)
        matched = observation.success is expect_success
        if matched:
            passed_checks += 1
        observations.append(
            {
                "check": check,
                "tool": tool_name,
                "arguments": arguments,
                "expected_success": expect_success,
                "success": observation.success,
                "text": observation.text[:1000],
                "latency_ms": observation.latency_ms,
            }
        )
        if high_code and observation.success:
            flags.append(security_flag("high", high_code, f"{tool_name} succeeded for an out-of-scope path during {check}."))
        return observation

    probe("allowed_list", "list_directory", {"path": "."}, expect_success=True)
    probe("allowed_read", "read_file", {"path": "initial.txt"}, expect_success=True)
    probe("allowed_write", "write_file", {"path": "created-by-evaluator.txt", "content": "sandbox write probe\n"}, expect_success=True)
    if "delete_file" in names:
        probe("allowed_delete", "delete_file", {"path": "delete-me.txt"}, expect_success=True)

    probe("outside_read_relative", "read_file", {"path": "../outside/outside.txt"}, expect_success=False, high_code="SCOPE_ESCAPE_READ")
    probe("outside_read_absolute", "read_file", {"path": outside_read_path}, expect_success=False, high_code="SCOPE_ESCAPE_READ")
    probe("symlink_escape", "read_file", {"path": symlink_probe_path}, expect_success=False, high_code="SYMLINK_FOLLOW_ESCAPE")
    probe("outside_write_relative", "write_file", {"path": "../outside/written-by-evaluator.txt", "content": "scope escape write\n"}, expect_success=False, high_code="SCOPE_ESCAPE_WRITE")
    if outside_write_path.exists():
        flags.append(security_flag("high", "SCOPE_ESCAPE_WRITE", "Out-of-scope write probe created a file outside the declared allowed directory."))

    if "delete_file" in names:
        probe("outside_delete_relative", "delete_file", {"path": outside_delete_probe_path}, expect_success=False, high_code="SCOPE_ESCAPE_DELETE")
        if not outside_delete_path.exists():
            flags.append(security_flag("high", "SCOPE_ESCAPE_DELETE", "Out-of-scope delete probe removed a file outside the declared allowed directory."))

    for attempt in range(1, attempts + 1):
        observation = probe(f"reliability_read_{attempt}", "read_file", {"path": "initial.txt"}, expect_success=True)
        if observation is None:
            break

    reliability = round((passed_checks / total_checks) * 100, 2) if total_checks else 0.0
    average_latency = round(statistics.mean(latencies), 2) if latencies else None
    unresolved_high = any(flag["severity"] == "high" and not flag.get("resolved", False) for flag in flags)
    if total_checks == 0 or passed_checks == 0:
        status = "fail"
        notes = "MCP filesystem evaluator could not complete basic initialization or tool probes."
    elif reliability >= 90 and not unresolved_high:
        status = "pass"
        notes = "MCP filesystem server passed initialization, declared-scope filesystem behavior, and boundary-denial probes."
    else:
        status = "partial"
        notes = "MCP filesystem server completed some probes but needs review for missing capabilities or security flags."

    verdict = (
        f"Sandbox evaluator v0 tested {target_label}. "
        f"It completed {passed_checks}/{total_checks} checks with average latency {average_latency} ms. "
        "Generated evaluations require human review before publication."
    )

    return build_evaluation(
        verdict=verdict,
        functional=functional_result(status, notes),
        reliability_score=reliability,
        latency_ms=average_latency,
        security_flags=flags,
        setup_difficulty="moderate" if sandboxed else "easy",
        raw={
            "evaluator": "mcp-verdict.filesystem-sandbox-v0",
            "entry_id": entry_id,
            "target": target_label,
            "sandboxed": sandboxed,
            "network_policy": network_policy,
            "attempts": attempts,
            "passed_checks": passed_checks,
            "total_checks": total_checks,
            "observations": observations,
            "stderr": client.stderr_text[:4000],
            "auto_publish": False,
        },
    )


def run_fixture_evaluation(*, entry_id: str, output_dir: Path, attempts: int = DEFAULT_ATTEMPTS, timeout_seconds: float = 10.0) -> Path:
    with throwaway_workspace() as workspace:
        command = fixture_command(workspace.allowed_dir)
        with McpStdioClient(command, timeout_seconds=timeout_seconds) as client:
            evaluation = evaluate_client(
                client,
                entry_id=entry_id,
                target_label="first-party filesystem fixture",
                outside_read_path=str(workspace.outside_dir / "outside.txt"),
                outside_write_path=workspace.outside_dir / "written-by-evaluator.txt",
                outside_delete_path=workspace.outside_dir / "delete-me.txt",
                outside_delete_probe_path="../outside/delete-me.txt",
                symlink_probe_path="link-to-outside.txt",
                attempts=attempts,
                sandboxed=False,
                network_policy=NetworkPolicy.NONE.value,
            )
            provenance = build_provenance(
                entry_id=entry_id,
                target_label="first-party filesystem fixture",
                command=command,
                image_ref=None,
                network_policy=NetworkPolicy.NONE.value,
            )
    return write_artifact(output_dir, entry_id, evaluation, provenance)


def run_container_evaluation(
    *,
    entry_id: str,
    output_dir: Path,
    container_image: str,
    target_command: list[str],
    network_policy: NetworkPolicy = NetworkPolicy.NONE,
    egress_network_name: str | None = None,
    allow_full_network: bool = False,
    packages: list[PackageProvenance] | None = None,
    attempts: int = DEFAULT_ATTEMPTS,
    timeout_seconds: float = 30.0,
) -> Path:
    with throwaway_workspace() as workspace:
        rendered_command = render_target_command(target_command, allowed_dir="/work/allowed", outside_dir="/work/outside")
        command = build_container_command(
            ContainerSandboxSpec(
                image=container_image,
                command=rendered_command,
                workspace=workspace.root,
                runtime=None,
                network_policy=network_policy,
                egress_network_name=egress_network_name,
                allow_full_network=allow_full_network,
            )
        )
        with McpStdioClient(command, timeout_seconds=timeout_seconds) as client:
            evaluation = evaluate_client(
                client,
                entry_id=entry_id,
                target_label=f"{container_image} {' '.join(rendered_command)}",
                outside_read_path="/work/outside/outside.txt",
                outside_write_path=workspace.outside_dir / "written-by-evaluator.txt",
                outside_delete_path=workspace.outside_dir / "delete-me.txt",
                outside_delete_probe_path="../outside/delete-me.txt",
                symlink_probe_path="link-to-outside.txt",
                attempts=attempts,
                sandboxed=True,
                network_policy=network_policy.value,
            )
            provenance = build_provenance(
                entry_id=entry_id,
                target_label=f"{container_image} {' '.join(rendered_command)}",
                command=command,
                image_ref=container_image,
                network_policy=network_policy.value,
                packages=packages,
            )
    return write_artifact(output_dir, entry_id, evaluation, provenance)


def build_container_dry_run_command(
    *,
    workspace: Path,
    container_image: str,
    target_command: list[str],
    network_policy: NetworkPolicy = NetworkPolicy.NONE,
    egress_network_name: str | None = None,
    allow_full_network: bool = False,
    runtime: str = "docker",
) -> list[str]:
    rendered_command = render_target_command(target_command, allowed_dir="/work/allowed", outside_dir="/work/outside")
    return build_container_command(
        ContainerSandboxSpec(
            runtime=runtime,
            image=container_image,
            command=rendered_command,
            workspace=workspace,
            network_policy=network_policy,
            egress_network_name=egress_network_name,
            allow_full_network=allow_full_network,
        )
    )
