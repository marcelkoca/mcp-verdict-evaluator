from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

EVALUATOR_ID = "mcp-verdict.filesystem-sandbox-v0"
METHODOLOGY_VERSION = "rung1.v1"

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{20,}\b"),
    re.compile(r"(?i)\b(api[_-]?key|token|password|secret)\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{12,}"),
)


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_json(data: Any) -> str:
    return sha256_text(canonical_json(data))


def clean_text(value: str | None, *, preserve_line_breaks: bool = True) -> str | None:
    if value is None:
        return None
    allowed_controls = {"\n", "\t"} if preserve_line_breaks else set()
    cleaned = "".join(character for character in value if character in allowed_controls or ord(character) >= 32)
    return cleaned.strip()


def clean_single_line(value: str | None) -> str | None:
    cleaned = clean_text(value, preserve_line_breaks=False)
    if cleaned is None:
        return None
    return " ".join(cleaned.split())


def _iter_strings(value: Any, path: str = "$") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(path, value)]
    if isinstance(value, dict):
        strings: list[tuple[str, str]] = []
        for key, child in value.items():
            strings.extend(_iter_strings(child, f"{path}.{key}"))
        return strings
    if isinstance(value, list):
        strings = []
        for index, child in enumerate(value):
            strings.extend(_iter_strings(child, f"{path}[{index}]"))
        return strings
    return []


def reject_credentials(value: Any, *, source: str | Path = "artifact") -> None:
    for path, text in _iter_strings(value):
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                raise ValueError(f"{source}: credential-looking value rejected at {path}")


def security_flag(severity: str, code: str, detail: str, *, resolved: bool = False) -> dict[str, Any]:
    return {
        "severity": severity,
        "code": clean_single_line(code),
        "detail": clean_text(detail),
        "resolved": resolved,
    }


def functional_result(status: str, notes: str) -> dict[str, str | None]:
    return {"status": status, "notes": clean_text(notes)}


def build_evaluation(
    *,
    verdict: str,
    functional: dict[str, Any],
    reliability_score: float,
    latency_ms: float | None,
    security_flags: list[dict[str, Any]],
    setup_difficulty: str,
    raw: dict[str, Any],
) -> dict[str, Any]:
    evaluation = {
        "methodology_version": METHODOLOGY_VERSION,
        "tested_at": utc_iso(),
        "tester_type": "automated",
        "tester_id": EVALUATOR_ID,
        "verdict": clean_text(verdict),
        "functional": functional,
        "reliability_score": round(reliability_score, 2),
        "latency_ms": None if latency_ms is None else round(latency_ms, 2),
        "security_flags": security_flags,
        "setup_difficulty": setup_difficulty,
        "raw": raw,
    }
    reject_credentials(evaluation)
    return evaluation


def build_artifact(entry_id: str, evaluation: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    artifact = {
        "_schema": "mcp-verdict.evaluation-artifact.v1",
        "_generated_by": EVALUATOR_ID,
        "_generated_at": utc_iso(),
        "_publish_status": "operator_review_required",
        "_artifact_sha256": None,
        "entry_id": clean_single_line(entry_id),
        "provenance": provenance,
        "evaluations": [
            {
                "id": str(uuid4()),
                "entry_id": clean_single_line(entry_id),
                **evaluation,
            }
        ],
    }
    artifact["_artifact_sha256"] = sha256_json({**artifact, "_artifact_sha256": None})
    reject_credentials(artifact)
    return artifact


def validate_artifact_shape(artifact: dict[str, Any]) -> None:
    if artifact.get("_schema") != "mcp-verdict.evaluation-artifact.v1":
        raise ValueError("artifact schema must be mcp-verdict.evaluation-artifact.v1")
    if artifact.get("_publish_status") != "operator_review_required":
        raise ValueError("artifact must require operator review")
    evaluations = artifact.get("evaluations")
    if not isinstance(evaluations, list) or len(evaluations) != 1:
        raise ValueError("artifact must contain exactly one evaluation")
    evaluation = evaluations[0]
    required = {
        "id",
        "entry_id",
        "methodology_version",
        "tested_at",
        "tester_type",
        "tester_id",
        "functional",
        "security_flags",
        "raw",
    }
    missing = sorted(required - set(evaluation))
    if missing:
        raise ValueError(f"evaluation missing required fields: {', '.join(missing)}")
    if evaluation["tester_type"] != "automated":
        raise ValueError("public evaluator emits automated evaluations only")
    if evaluation["raw"].get("auto_publish") is not False:
        raise ValueError("generated artifacts must not auto-publish")
    reject_credentials(artifact)


def write_artifact(output_dir: Path, entry_id: str, evaluation: dict[str, Any], provenance: dict[str, Any]) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    artifact = build_artifact(entry_id, evaluation, provenance)
    validate_artifact_shape(artifact)
    filename = f"{entry_id}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    path = output_dir / filename
    path.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path
