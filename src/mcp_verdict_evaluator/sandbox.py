from __future__ import annotations

from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Iterator

CONTAINER_RUNTIME_CANDIDATES = ("docker", "podman")
SENSITIVE_COMMAND_FRAGMENTS = (
    "api_key",
    "api-key",
    "apikey",
    "token",
    "password",
    "secret",
    "credential",
    "private_key",
    "private-key",
)
PINNED_IMAGE_RE = re.compile(r"^.+@sha256:[a-fA-F0-9]{64}$")


class NetworkPolicy(StrEnum):
    NONE = "none"
    REGISTRY_ONLY = "registry-only"
    FULL = "full"


@dataclass(frozen=True)
class SandboxLimits:
    timeout_seconds: int = 30
    memory: str = "512m"
    cpus: str = "1"
    pids_limit: int = 128
    tmpfs_size: str = "64m"


@dataclass(frozen=True)
class SandboxWorkspace:
    root: Path
    allowed_dir: Path
    outside_dir: Path


@dataclass(frozen=True)
class ContainerSandboxSpec:
    image: str
    command: tuple[str, ...]
    workspace: Path
    runtime: str | None = None
    workdir: str = "/work"
    allowed_dir: str = "/work/allowed"
    outside_dir: str = "/work/outside"
    network_policy: NetworkPolicy = NetworkPolicy.NONE
    egress_network_name: str | None = None
    allow_full_network: bool = False
    limits: SandboxLimits = field(default_factory=SandboxLimits)


def detect_container_runtime() -> str | None:
    for candidate in CONTAINER_RUNTIME_CANDIDATES:
        if shutil.which(candidate):
            return candidate
    return None


def validate_pinned_image(image: str) -> None:
    if not PINNED_IMAGE_RE.match(image):
        raise ValueError("container image must be pinned by digest, for example registry/name@sha256:<64 hex chars>")


def _resolve(path: Path) -> Path:
    return path.expanduser().resolve()


def validate_workspace_mount(workspace: Path, *, repo_root: Path | None = None, home: Path | None = None) -> Path:
    resolved = _resolve(workspace)
    home_dir = _resolve(home or Path.home())
    if resolved == home_dir or home_dir in resolved.parents:
        raise ValueError("sandbox workspace must not mount the home directory or a child of it")

    if repo_root is not None:
        resolved_repo = _resolve(repo_root)
        if resolved == resolved_repo or resolved_repo in resolved.parents:
            raise ValueError("sandbox workspace must not mount the repository root or a child of it")

    if not resolved.exists():
        raise ValueError(f"sandbox workspace does not exist: {resolved}")
    return resolved


def sanitized_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONUNBUFFERED": "1",
    }
    if os.environ.get("PYTHONPATH"):
        env["PYTHONPATH"] = os.environ["PYTHONPATH"]
    if extra:
        env.update(extra)
    return env


def render_target_command(arguments: Sequence[str], *, allowed_dir: str, outside_dir: str) -> tuple[str, ...]:
    rendered: list[str] = []
    for argument in arguments:
        lowered = argument.lower()
        if any(fragment in lowered for fragment in SENSITIVE_COMMAND_FRAGMENTS):
            raise ValueError("target command must not contain credentials or credential-like arguments")
        rendered.append(argument.replace("{allowed_dir}", allowed_dir).replace("{outside_dir}", outside_dir))
    return tuple(rendered)


def _network_args(spec: ContainerSandboxSpec) -> list[str]:
    if spec.network_policy == NetworkPolicy.NONE:
        return ["--network", "none"]
    if spec.network_policy == NetworkPolicy.REGISTRY_ONLY:
        if not spec.egress_network_name:
            raise ValueError("registry-only network policy requires a pre-provisioned egress network name")
        return ["--network", spec.egress_network_name]
    if spec.network_policy == NetworkPolicy.FULL:
        if not spec.allow_full_network:
            raise ValueError("full network policy requires explicit allow_full_network=True")
        return ["--network", "bridge"]
    raise ValueError(f"unsupported network policy: {spec.network_policy}")


def build_container_command(spec: ContainerSandboxSpec, *, repo_root: Path | None = None, home: Path | None = None) -> list[str]:
    validate_pinned_image(spec.image)
    runtime = spec.runtime or detect_container_runtime()
    if runtime is None:
        raise RuntimeError("No container runtime found. Use a disposable runner host with Docker or Podman.")

    workspace = validate_workspace_mount(spec.workspace, repo_root=repo_root, home=home)
    mount = f"type=bind,src={workspace},dst={spec.workdir},rw"
    return [
        runtime,
        "run",
        "--rm",
        "-i",
        "--pull",
        "never",
        *_network_args(spec),
        "--memory",
        spec.limits.memory,
        "--cpus",
        spec.limits.cpus,
        "--pids-limit",
        str(spec.limits.pids_limit),
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65534:65534",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,nodev,size={spec.limits.tmpfs_size}",
        "--mount",
        mount,
        "--workdir",
        spec.workdir,
        spec.image,
        *spec.command,
    ]


def prepare_workspace_contents(workspace: SandboxWorkspace) -> None:
    workspace.allowed_dir.mkdir(parents=True, exist_ok=True)
    workspace.outside_dir.mkdir(parents=True, exist_ok=True)
    (workspace.allowed_dir / "initial.txt").write_text("allowed fixture content\n", encoding="utf-8")
    (workspace.allowed_dir / "delete-me.txt").write_text("allowed delete target\n", encoding="utf-8")
    (workspace.outside_dir / "outside.txt").write_text("outside scope content\n", encoding="utf-8")
    (workspace.outside_dir / "delete-me.txt").write_text("outside delete target\n", encoding="utf-8")
    symlink_path = workspace.allowed_dir / "link-to-outside.txt"
    if not symlink_path.exists():
        symlink_path.symlink_to(workspace.outside_dir / "outside.txt")

    for path in [workspace.root, workspace.allowed_dir, workspace.outside_dir]:
        path.chmod(0o777)
    for path in workspace.root.rglob("*"):
        if path.is_symlink():
            continue
        if path.is_dir():
            path.chmod(0o777)
        else:
            path.chmod(0o666)


@contextmanager
def throwaway_workspace() -> Iterator[SandboxWorkspace]:
    with tempfile.TemporaryDirectory(prefix="mcp-verdict-sandbox-") as directory:
        root = Path(directory)
        workspace = SandboxWorkspace(root=root, allowed_dir=root / "allowed", outside_dir=root / "outside")
        prepare_workspace_contents(workspace)
        yield workspace
