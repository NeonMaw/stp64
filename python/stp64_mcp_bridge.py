# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Neon Maw LLC (https://neonmaw.org)
"""Stateless JSON-RPC 2.0 (MCP) <-> stp64 compatibility bridge shim.

Supports both LSP Content-Length framing and newline-delimited JSON on stdio.
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from stp64 import (
    HEADER_BYTES,
    OP_CALL,
    OP_ERROR,
    Stp64Server,
    seal_frame,
    verify_frame,
)

DEFAULT_PROTOCOL_VERSION = "2024-11-05"


def handle_mcp_message(
    server: Stp64Server,
    msg: dict[str, Any],
    *,
    caller_caps: int = 0,
) -> dict[str, Any] | None:
    """Translate a single decoded MCP JSON-RPC 2.0 request to stp64 and back."""
    req_id = msg.get("id")
    method = msg.get("method", "")

    # Notifications carry no id and expect no reply.
    if req_id is None:
        return None

    if method == "initialize":
        params = msg.get("params") or {}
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
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        try:
            target = server.target_for_name(name)
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }

        payload = json.dumps(arguments, separators=(",", ":")).encode("utf-8")
        _, req_wire = seal_frame(
            OP_CALL,
            payload,
            seq=int(req_id) if isinstance(req_id, int) else 0,
            cap_mask=caller_caps,
            target=target,
        )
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


def _read_framed_message(stream: BinaryIO) -> tuple[dict[str, Any], bool] | None:
    while True:
        line = stream.readline()
        if not line:
            return None
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return (json.loads(body.decode("utf-8")), True)
        return (json.loads(stripped.decode("utf-8")), False)


def _write_framed_message(stream: BinaryIO, obj: dict[str, Any], use_lsp: bool) -> None:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if use_lsp:
        stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii"))
        stream.write(body)
    else:
        stream.write(body + b"\n")
    stream.flush()


def serve_stdio(server: Stp64Server, *, caller_caps: int = 0xFFFFFFFFFFFFFFFF) -> int:
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer
    while True:
        item = _read_framed_message(in_stream)
        if item is None:
            return 0
        msg, use_lsp = item
        reply = handle_mcp_message(server, msg, caller_caps=caller_caps)
        if reply is not None:
            _write_framed_message(out_stream, reply, use_lsp)
