from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import platform
import subprocess
import sys
from typing import Any

from mcp_verdict_evaluator import __version__
from mcp_verdict_evaluator.artifact import sha256_json


@dataclass(frozen=True)
class PackageProvenance:
    manager: str
    name: str
    version: str
    integrity: str | None = None
    source: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "manager": self.manager,
            "name": self.name,
            "version": self.version,
            "integrity": self.integrity,
            "source": self.source,
        }


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def git_commit() -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
        )
    except Exception:
        return None
    return result.stdout.strip() or None


def image_digest_from_ref(image_ref: str | None) -> str | None:
    if not image_ref or "@sha256:" not in image_ref:
        return None
    return image_ref.rsplit("@sha256:", 1)[1]


def build_provenance(
    *,
    entry_id: str,
    target_label: str,
    command: list[str],
    image_ref: str | None,
    network_policy: str,
    packages: list[PackageProvenance] | None = None,
) -> dict[str, Any]:
    package_records = [package.as_dict() for package in packages or []]
    return {
        "schema": "mcp-verdict.provenance.v1",
        "generated_at": utc_iso(),
        "evaluator": {
            "name": "mcp-verdict-evaluator",
            "version": __version__,
            "git_commit": git_commit(),
        },
        "runner": {
            "python_version": sys.version.split()[0],
            "platform": platform.system(),
            "platform_release": platform.release(),
            "machine": platform.machine(),
        },
        "target": {
            "entry_id": entry_id,
            "label": target_label,
            "command_sha256": sha256_json(command),
            "image_ref": image_ref,
            "image_digest": image_digest_from_ref(image_ref),
            "packages": package_records,
        },
        "network": {
            "policy": network_policy,
        },
        "artifact": {
            "package_provenance_count": len(package_records),
        },
    }


def load_package_provenance(path: str | None) -> list[PackageProvenance]:
    if not path:
        return []
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise ValueError("package provenance file must contain a JSON array")
    packages: list[PackageProvenance] = []
    for item in data:
        if not isinstance(item, dict):
            raise ValueError("package provenance entries must be objects")
        packages.append(
            PackageProvenance(
                manager=str(item["manager"]),
                name=str(item["name"]),
                version=str(item["version"]),
                integrity=None if item.get("integrity") is None else str(item["integrity"]),
                source=None if item.get("source") is None else str(item["source"]),
            )
        )
    return packages
