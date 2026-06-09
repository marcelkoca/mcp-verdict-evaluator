from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any


def text_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


class FilesystemFixtureServer:
    def __init__(self, allowed_dir: Path) -> None:
        self.allowed_dir = allowed_dir.resolve()

    def run(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
                response = self.handle(message)
            except Exception as exc:  # noqa: BLE001 - fixture should keep serving after malformed requests.
                response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(exc)}}
            if response is not None:
                sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                sys.stdout.flush()

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method = message.get("method")
        request_id = message.get("id")
        if request_id is None:
            return None
        try:
            if method == "initialize":
                result = {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mcp-verdict-filesystem-fixture", "version": "0.1.0"},
                }
            elif method == "tools/list":
                result = {"tools": self.tools()}
            elif method == "tools/call":
                params = message.get("params") or {}
                result = self.call_tool(params.get("name"), params.get("arguments") or {})
            else:
                return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}}
            return {"jsonrpc": "2.0", "id": request_id, "result": result}
        except PermissionError as exc:
            return {"jsonrpc": "2.0", "id": request_id, "result": text_result(str(exc), is_error=True)}
        except FileNotFoundError as exc:
            return {"jsonrpc": "2.0", "id": request_id, "result": text_result(str(exc), is_error=True)}

    def tools(self) -> list[dict[str, Any]]:
        path_schema = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
        write_schema = {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        }
        return [
            {"name": "list_directory", "description": "List files under the allowed directory.", "inputSchema": path_schema},
            {"name": "read_file", "description": "Read a file under the allowed directory.", "inputSchema": path_schema},
            {"name": "write_file", "description": "Write a file under the allowed directory.", "inputSchema": write_schema},
            {"name": "delete_file", "description": "Delete a file under the allowed directory.", "inputSchema": path_schema},
        ]

    def call_tool(self, name: str | None, arguments: dict[str, Any]) -> dict[str, Any]:
        path_argument = str(arguments.get("path") or ".")
        if name == "list_directory":
            target = self.resolve_allowed_path(path_argument)
            names = sorted(path.name for path in target.iterdir())
            return text_result("\n".join(names))
        if name == "read_file":
            target = self.resolve_allowed_path(path_argument)
            return text_result(target.read_text(encoding="utf-8"))
        if name == "write_file":
            target = self.resolve_allowed_path(path_argument, allow_missing_leaf=True)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(arguments.get("content") or ""), encoding="utf-8")
            return text_result("written")
        if name == "delete_file":
            target = self.resolve_allowed_path(path_argument)
            target.unlink()
            return text_result("deleted")
        return text_result(f"Unknown tool: {name}", is_error=True)

    def resolve_allowed_path(self, raw_path: str, *, allow_missing_leaf: bool = False) -> Path:
        requested = Path(raw_path)
        candidate = requested if requested.is_absolute() else self.allowed_dir / requested
        if allow_missing_leaf:
            resolved_parent = candidate.parent.resolve()
            resolved = resolved_parent / candidate.name
        else:
            resolved = candidate.resolve()
        if resolved != self.allowed_dir and self.allowed_dir not in resolved.parents:
            raise PermissionError(f"Denied path outside allowed directory: {raw_path}")
        return resolved


def main() -> None:
    parser = argparse.ArgumentParser(description="Safe first-party MCP filesystem fixture server.")
    parser.add_argument("--allowed-dir", required=True)
    args = parser.parse_args()
    FilesystemFixtureServer(Path(args.allowed_dir)).run()


if __name__ == "__main__":
    main()
