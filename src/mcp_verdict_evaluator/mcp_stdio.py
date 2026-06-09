from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from typing import Any

from mcp_verdict_evaluator.sandbox import sanitized_subprocess_env


@dataclass(frozen=True)
class JsonRpcResult:
    response: dict[str, Any]
    latency_ms: float


class McpStdioClient:
    """Small line-delimited JSON-RPC client for stdio MCP evaluators."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        timeout_seconds: float = 10.0,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.command = list(command)
        self.timeout_seconds = timeout_seconds
        self.cwd = cwd
        self.env = sanitized_subprocess_env(env)
        self._next_id = 1
        self._stdout_messages: queue.Queue[dict[str, Any]] = queue.Queue()
        self._stderr_lines: queue.Queue[str] = queue.Queue()
        self._unmatched: list[dict[str, Any]] = []
        self.process: subprocess.Popen[str] | None = None

    def __enter__(self) -> McpStdioClient:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    @property
    def stderr_text(self) -> str:
        lines: list[str] = []
        while True:
            try:
                lines.append(self._stderr_lines.get_nowait())
            except queue.Empty:
                break
        return "".join(lines)

    def start(self) -> None:
        if self.process is not None:
            return
        self.process = subprocess.Popen(
            self.command,
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert self.process.stdout is not None
        assert self.process.stderr is not None
        threading.Thread(target=self._read_stdout, args=(self.process.stdout,), daemon=True).start()
        threading.Thread(target=self._read_stderr, args=(self.process.stderr,), daemon=True).start()

    def close(self) -> None:
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        self.process = None

    def request(self, method: str, params: dict[str, Any] | None = None) -> JsonRpcResult:
        request_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

        started = time.perf_counter()
        deadline = started + self.timeout_seconds
        while time.perf_counter() < deadline:
            for index, message in enumerate(self._unmatched):
                if message.get("id") == request_id:
                    self._unmatched.pop(index)
                    return JsonRpcResult(response=message, latency_ms=(time.perf_counter() - started) * 1000)
            timeout = max(0.0, min(0.1, deadline - time.perf_counter()))
            try:
                message = self._stdout_messages.get(timeout=timeout)
            except queue.Empty:
                self._raise_if_exited()
                continue
            if message.get("id") == request_id:
                return JsonRpcResult(response=message, latency_ms=(time.perf_counter() - started) * 1000)
            self._unmatched.append(message)
        self._raise_if_exited()
        raise TimeoutError(f"Timed out waiting for JSON-RPC response to {method}")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def _send(self, payload: dict[str, Any]) -> None:
        if self.process is None:
            self.start()
        assert self.process is not None
        if self.process.poll() is not None:
            raise RuntimeError(f"MCP process exited before request: {self.process.returncode}")
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.process.stdin.flush()

    def _raise_if_exited(self) -> None:
        if self.process is not None and self.process.poll() is not None:
            raise RuntimeError(f"MCP process exited with status {self.process.returncode}: {self.stderr_text}")

    def _read_stdout(self, stream: Any) -> None:
        for line in stream:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                message = json.loads(stripped)
            except json.JSONDecodeError:
                self._stdout_messages.put({"jsonrpc": "2.0", "error": {"code": -32700, "message": stripped}})
                continue
            if isinstance(message, dict):
                self._stdout_messages.put(message)

    def _read_stderr(self, stream: Any) -> None:
        for line in stream:
            self._stderr_lines.put(line)
