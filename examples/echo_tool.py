# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Neon Maw LLC (https://neonmaw.org)
"""30-second quickstart example: echo & upper tools over stp64 or MCP stdio."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))

from stp64 import ERR_CAP_DENIED, OP_ERROR, Stp64Client, Stp64MmapPageTransport, Stp64Server
from stp64_mcp_bridge import serve_stdio

CAP_READ = 1 << 0
CAP_TRANSFORM = 1 << 1


def build_server() -> Stp64Server:
    srv = Stp64Server(name="stp64-echo", version="0.1.1")

    @srv.tool(
        "echo",
        target="ECHO",
        caps=CAP_READ,
        description="Echo back the provided message string.",
        schema={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    )
    def echo_tool(args: dict) -> dict:
        return {"echo": str(args.get("text", ""))}

    @srv.tool(
        "upper",
        target="UPPER",
        caps=CAP_READ | CAP_TRANSFORM,
        description="Return text converted to uppercase (requires CAP_TRANSFORM).",
        schema={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    )
    def upper_tool(args: dict) -> dict:
        return {"upper": str(args.get("text", "")).upper()}

    return srv


def run_demo() -> int:
    srv = build_server()
    with Stp64MmapPageTransport(srv) as transport:
        client = Stp64Client(transport.send, cap_mask=CAP_READ)
        _, ok_body = client.call("ECHO", {"text": "hello from stp64"})
        err_frame, err_body = client.call("UPPER", {"text": "blocked without cap"})
        _, ok_upper = client.call("UPPER", {"text": "allowed with cap"}, cap_mask=CAP_READ | CAP_TRANSFORM)

    print(f"[ECHO  OK   ] {ok_body.decode('utf-8')}")
    print(f"[UPPER DENY ] op={err_frame.op} body={err_body.decode('utf-8')}")
    print(f"[UPPER OK   ] {ok_upper.decode('utf-8')}")
    assert err_frame.op == OP_ERROR and err_body.decode("utf-8").startswith(f"{ERR_CAP_DENIED}:")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="stp64 quickstart example")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true", help="Run in-process mmap demo + cap check")
    mode.add_argument("--mcp-stdio", action="store_true", help="Serve via drop-in MCP JSON-RPC bridge")
    args = p.parse_args()
    if args.demo:
        return run_demo()
    return serve_stdio(build_server(), caller_caps=CAP_READ | CAP_TRANSFORM)


if __name__ == "__main__":
    raise SystemExit(main())
