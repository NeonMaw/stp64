# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Neon Maw LLC (https://neonmaw.org)
"""Unit tests for stp64 Python SDK, security gates, transports, and MCP bridge."""

from __future__ import annotations

import inspect
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "examples"))

import stp64
from echo_tool import CAP_READ, CAP_TRANSFORM, build_server
from stp64_mcp_bridge import handle_mcp_message, serve_stdio


def _lsp(obj: dict) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


class TestStp64Protocol(unittest.TestCase):
    C_KNOWN_VECTOR_HEX = (
        "53545036345630310100000003000000000000000b0000002a00000000000000"
        "090000000000000028fb95eb6f9b25dfa28c2508843f3b264543484f00000000"
    )

    def test_clean_round_trip(self) -> None:
        payload = b"hello stp64"
        _, wire = stp64.seal_frame(stp64.OP_CALL, payload, seq=42, cap_mask=0x09, target="ECHO")
        self.assertEqual(len(wire), 64 + len(payload))
        self.assertEqual(wire[:64].hex(), self.C_KNOWN_VECTOR_HEX)
        frame, healed = stp64.verify_frame(wire[:64], payload, required_caps=0x09)
        self.assertEqual(healed, 0)
        self.assertEqual(frame.op, stp64.OP_CALL)
        self.assertEqual(frame.seq, 42)
        self.assertEqual(frame.cap_mask, 0x09)
        self.assertEqual(stp64.decode_target(frame.target), "ECHO")

    def test_exhaustive_512_single_bit_header_heals(self) -> None:
        payload = b"hello stp64"
        _, wire = stp64.seal_frame(stp64.OP_CALL, payload, seq=42, cap_mask=0x09, target="ECHO")
        clean_hdr = wire[:64]
        for byte_idx in range(64):
            for bit_idx in range(8):
                mut = bytearray(clean_hdr)
                mut[byte_idx] ^= 1 << bit_idx
                frame, healed = stp64.verify_frame(bytes(mut), payload, required_caps=0x09)
                self.assertEqual(healed, 1)
                self.assertEqual(frame.pack(), clean_hdr)

    def test_double_bit_faults_rejected(self) -> None:
        payload = b"hello stp64"
        _, wire = stp64.seal_frame(stp64.OP_CALL, payload, seq=42, cap_mask=0x09, target="ECHO")
        for w_off in (0, 8, 16, 24, 32, 40, 48, 56):
            mut = bytearray(wire[:64])
            mut[w_off] ^= 0x03
            with self.assertRaises(stp64.Stp64Error) as ctx:
                stp64.verify_frame(bytes(mut), payload, required_caps=0x09)
            self.assertEqual(ctx.exception.code, stp64.ERR_ECC_DOUBLE)

    def test_negative_gates(self) -> None:
        payload = b"hello stp64"
        _, wire = stp64.seal_frame(stp64.OP_CALL, payload, seq=1, cap_mask=0x01, target="ECHO")

        with self.assertRaises(stp64.Stp64Error) as c_fnv:
            stp64.verify_frame(wire[:64], b"jello stp64", required_caps=0x01)
        self.assertEqual(c_fnv.exception.code, stp64.ERR_FNV1A)

        with self.assertRaises(stp64.Stp64Error) as c_cap:
            stp64.verify_frame(wire[:64], payload, required_caps=0x02)
        self.assertEqual(c_cap.exception.code, stp64.ERR_CAP_DENIED)

        with self.assertRaises(stp64.Stp64Error) as c_len:
            stp64.seal_frame(stp64.OP_CALL, b"x" * (stp64.MAX_INLINE_BYTES + 1), target="BIG")
        self.assertEqual(c_len.exception.code, stp64.ERR_LEN)

        with self.assertRaises(stp64.Stp64Error) as c_op:
            stp64.seal_frame(99, b"", target="BAD")
        self.assertEqual(c_op.exception.code, stp64.ERR_OP)

    def test_target_normalization_and_validation(self) -> None:
        srv = build_server()
        with stp64.Stp64MmapPageTransport(srv) as tx:
            client = stp64.Stp64Client(tx.send, cap_mask=CAP_READ)
            frame, body = client.call("echo", {"text": "case-ok"})
            self.assertEqual(frame.op, stp64.OP_RESULT)
            self.assertEqual(json.loads(body), {"echo": "case-ok"})

        for bad in ("TOOLONGNAME", "BAD\x01", "non\u00e9"):
            with self.assertRaises(stp64.Stp64Error) as ctx:
                stp64.encode_target(bad)
            self.assertEqual(ctx.exception.code, stp64.ERR_TARGET)

        with self.assertRaises(ValueError):
            @srv.tool("very_long_tool_name")
            def _ignored(args: dict) -> dict:
                return args

    def test_error_seq_preserved_and_exception_sanitized(self) -> None:
        srv = stp64.Stp64Server("err-test", debug=False)

        @srv.tool("boom", target="BOOM", caps=0)
        def _boom(_args: dict) -> dict:
            raise RuntimeError("secret-internal-path-token")

        _, req = stp64.seal_frame(stp64.OP_CALL, b"{}", seq=77, cap_mask=0, target="BOOM")
        resp = srv.dispatch_wire(req)
        frame, _ = stp64.verify_frame(resp[:64], resp[64:])
        self.assertEqual(frame.op, stp64.OP_ERROR)
        self.assertEqual(frame.seq, 77)
        self.assertEqual(resp[64:], b"internal tool error")

        # Debug mode opt-in exposes diagnostics while still preserving seq.
        srv_dbg = stp64.Stp64Server("err-dbg", debug=True)

        @srv_dbg.tool("boom", target="BOOM", caps=0)
        def _boom_dbg(_args: dict) -> dict:
            raise RuntimeError("visible-in-debug")

        resp_dbg = srv_dbg.dispatch_wire(req)
        f_dbg, _ = stp64.verify_frame(resp_dbg[:64], resp_dbg[64:])
        self.assertEqual(f_dbg.seq, 77)
        self.assertIn(b"visible-in-debug", resp_dbg[64:])

    def test_sandboxed_ref_blocks_traversal_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "allowed"
            root.mkdir()
            good = root / "sample.bin"
            good.write_bytes(b"ok")
            outside = Path(td) / "outside.secret"
            outside.write_bytes(b"nope")

            self.assertEqual(stp64.resolve_sandboxed_ref(root, "sample.bin"), good.resolve())
            for bad in ("../secret", "..\\secret", "/etc/passwd", "C:\\windows\\win.ini", "a\x00b", ""):
                with self.assertRaises(stp64.Stp64Error):
                    stp64.resolve_sandboxed_ref(root, bad)

            link = root / "escape.bin"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("OS permissions forbid creating symlinks in temp directory")
            with self.assertRaises(stp64.Stp64Error) as ctx:
                stp64.resolve_sandboxed_ref(root, "escape.bin")
            self.assertEqual(ctx.exception.code, stp64.ERR_CAP_DENIED)

    def test_mmap_and_large_pipe_transports(self) -> None:
        srv = build_server()
        with stp64.Stp64MmapPageTransport(srv) as mm_tx:
            client = stp64.Stp64Client(mm_tx.send, cap_mask=CAP_READ)
            pong = client.ping()
            self.assertEqual(pong.op, stp64.OP_PING)
            _, body = client.call("ECHO", {"text": "mmap"})
            self.assertEqual(json.loads(body), {"echo": "mmap"})

        large_text = "A" * 32768
        with stp64.Stp64PipeTransport(srv) as pipe_tx:
            client = stp64.Stp64Client(pipe_tx.send, cap_mask=CAP_READ | CAP_TRANSFORM)
            _, body = client.call("UPPER", {"text": large_text})
            self.assertEqual(json.loads(body), {"upper": large_text})

    def test_mcp_bridge_defaults_and_hardening(self) -> None:
        # Fail-closed default signature check
        sig = inspect.signature(serve_stdio)
        self.assertEqual(sig.parameters["caller_caps"].default, 0)

        srv = build_server()
        self.assertIsNone(handle_mcp_message(srv, {"jsonrpc": "2.0", "method": "notifications/initialized"}))

        init = handle_mcp_message(
            srv,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        )
        self.assertEqual(init["result"]["serverInfo"]["name"], "stp64-echo")

        tools = handle_mcp_message(srv, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual([t["name"] for t in tools["result"]["tools"]], ["echo", "upper"])

        # Omitted caller_caps fails closed on tools/call.
        default_denied = handle_mcp_message(
            srv,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hi"}}},
        )
        self.assertTrue(default_denied["result"]["isError"])

        ok_call = handle_mcp_message(
            srv,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hi"}}},
            caller_caps=CAP_READ,
        )
        self.assertFalse(ok_call["result"]["isError"])
        self.assertEqual(json.loads(ok_call["result"]["content"][0]["text"]), {"echo": "hi"})
        self.assertTrue(srv.last_call_flags & stp64.FLAG_UNTRUSTED)

        # Malformed JSON line returns -32700 and bridge continues processing next request.
        rx = io.BytesIO(b"{bad json\n" + _lsp({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
        tx = io.BytesIO()
        rc = serve_stdio(srv, in_stream=rx, out_stream=tx)
        self.assertEqual(rc, 0)
        raw_out = tx.getvalue()
        nl_idx = raw_out.index(b"\n")
        err_msg = json.loads(raw_out[:nl_idx].decode("utf-8"))
        self.assertEqual(err_msg["error"]["code"], -32700)
        rest = raw_out[nl_idx + 1 :]
        sep = rest.index(b"\r\n\r\n") + 4
        ping_reply = json.loads(rest[sep:].decode("utf-8"))
        self.assertEqual(ping_reply["id"], 5)

        # Oversized Content-Length fails closed (-32600, rc=1) without allocating buffer.
        rx_big = io.BytesIO(b"Content-Length: 999999999\r\n\r\n")
        tx_big = io.BytesIO()
        rc_big = serve_stdio(srv, in_stream=rx_big, out_stream=tx_big)
        self.assertEqual(rc_big, 1)
        big_out = tx_big.getvalue()
        big_sep = big_out.index(b"\r\n\r\n") + 4
        big_err = json.loads(big_out[big_sep:].decode("utf-8"))
        self.assertEqual(big_err["error"]["code"], -32600)


if __name__ == "__main__":
    unittest.main()
