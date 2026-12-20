# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Neon Maw LLC (https://neonmaw.org)
"""Stateless JSON-RPC 2.0 (MCP) <-> stp64 compatibility bridge shim (v0.1.1).

Supports both LSP Content-Length framing and newline-delimited JSON on stdio,
with fail-closed caller capabilities, bounded Content-Length validation, and
FLAG_UNTRUSTED stamping on bridged external tool calls.
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from stp64 import (
    FLAG_UNTRUSTED,
    HEADER_BYTES,
    MAX_INLINE_BYTES,
    OP_CALL,
    OP_ERROR,
    Stp64Server,
    seal_frame,
    verify_frame,
)

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
DEFAULT_MAX_MCP_BYTES = MAX_INLINE_BYTES + 4096
MAX_HEADER_LINES = 16
MAX_HEADER_LINE_BYTES = 1024


class _JsonRpcProtocolError(Exception):
    def __init__(self, code: int, message: str, *, use_lsp: bool, fatal: bool):
        super().__init__(message)
        self.code = code
        self.message = message
        self.use_lsp = use_lsp
        self.fatal = fatal


def _stream_read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise _JsonRpcProtocolError(
                -32700, "Truncated Content-Length body", use_lsp=True, fatal=True
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _drain_line(stream: BinaryIO) -> None:
    while True:
        chunk = stream.read(4096)
        if not chunk or b"\n" in chunk:
            return


def handle_mcp_message(
    server: Stp64Server,
    msg: dict[str, Any],
    *,
    caller_caps: int = 0,
    untrusted: bool = True,
) -> dict[str, Any] | None:
    """Translate a single decoded MCP JSON-RPC 2.0 request to stp64 and back.

    Defaults to caller_caps=0 (fail-closed) and untrusted=True (FLAG_UNTRUSTED).
    """
    if not isinstance(msg, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }

    req_id = msg.get("id")
    method = msg.get("method", "")

    # Notifications carry no id and expect no reply.
    if req_id is None:
        return None

    if method == "initialize":
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params"},
            }
        pver = params.get("protocolVersion", DEFAULT_PROTOCOL_VERSION)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": pver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": server.name, "version": server.version},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        tools = [
            {
                "name": t["name"],
                "description": t["description"],
                "inputSchema": t["inputSchema"],
            }
            for t in server.list_tools()
        ]
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

    if method == "tools/call":
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params"},
            }
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "arguments must be an object"},
            }
        try:
            target = server.target_for_name(name)
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }

        payload = json.dumps(arguments, separators=(",", ":")).encode("utf-8")
        try:
            _, req_wire = seal_frame(
                OP_CALL,
                payload,
                flags=FLAG_UNTRUSTED if untrusted else 0,
                seq=int(req_id) if isinstance(req_id, int) else 0,
                cap_mask=caller_caps,
                target=target,
            )
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }

        resp_wire = server.dispatch_wire(req_wire)
        frame, _ = verify_frame(resp_wire[:HEADER_BYTES], resp_wire[HEADER_BYTES:])
        body_text = resp_wire[HEADER_BYTES:].decode("utf-8", errors="replace")
        is_error = frame.op == OP_ERROR
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": body_text}],
                "isError": is_error,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_framed_message(
    stream: BinaryIO,
    max_bytes: int = DEFAULT_MAX_MCP_BYTES,
) -> tuple[dict[str, Any], bool] | None:
    while True:
        line = stream.readline(max_bytes + 256)
        if not line:
            return None
        if len(line) > max_bytes:
            if not line.endswith(b"\n"):
                _drain_line(stream)
            raise _JsonRpcProtocolError(
                -32600,
                "Message exceeds maximum allowed size",
                use_lsp=False,
                fatal=False,
            )
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                raise _JsonRpcProtocolError(
                    -32700, "Invalid Content-Length header", use_lsp=True, fatal=True
                )
            if length < 0:
                raise _JsonRpcProtocolError(
                    -32700, "Invalid Content-Length header", use_lsp=True, fatal=True
                )

            saw_blank = False
            for _ in range(MAX_HEADER_LINES):
                hdr = stream.readline(MAX_HEADER_LINE_BYTES)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    saw_blank = True
                    break
            if not saw_blank:
                raise _JsonRpcProtocolError(
                    -32600, "Excessive header lines", use_lsp=True, fatal=True
                )
            if length > max_bytes:
                raise _JsonRpcProtocolError(
                    -32600,
                    f"Content-Length {length} exceeds maximum {max_bytes}",
                    use_lsp=True,
                    fatal=True,
                )
            body = _stream_read_exact(stream, length)
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise _JsonRpcProtocolError(
                    -32700, "Parse error", use_lsp=True, fatal=False
                )
            return (parsed, True)

        try:
            parsed = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise _JsonRpcProtocolError(
                -32700, "Parse error", use_lsp=False, fatal=False
            )
        return (parsed, False)


def _write_framed_message(stream: BinaryIO, obj: dict[str, Any], use_lsp: bool) -> None:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if use_lsp:
        stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii"))
        stream.write(body)
    else:
        stream.write(body + b"\n")
    stream.flush()


def serve_stdio(
    server: Stp64Server,
    *,
    caller_caps: int = 0,
    max_message_bytes: int = DEFAULT_MAX_MCP_BYTES,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    """Serve MCP JSON-RPC 2.0 requests over stdio with fail-closed defaults."""
    rx = sys.stdin.buffer if in_stream is None else in_stream
    tx = sys.stdout.buffer if out_stream is None else out_stream
    while True:
        try:
            item = _read_framed_message(rx, max_bytes=max_message_bytes)
        except _JsonRpcProtocolError as exc:
            _write_framed_message(
                tx,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": exc.code, "message": exc.message},
                },
                exc.use_lsp,
            )
            if exc.fatal:
                return 1
            continue
        if item is None:
            return 0
        msg, use_lsp = item
        reply = handle_mcp_message(server, msg, caller_caps=caller_caps)
        if reply is not None:
            _write_framed_message(tx, reply, use_lsp)
