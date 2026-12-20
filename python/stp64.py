# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Neon Maw LLC (https://neonmaw.org)
"""stp64 — Structured Tool Protocol (64-Byte Cache-Line Wire Framing), v0.1.1.

Zero-dependency Python 3.10+ reference SDK byte-compatible with include/stp64.h.
"""

from __future__ import annotations

import argparse
import json
import mmap
import os
import re
import struct
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

MAGIC = b"STP64V01"
VERSION = 1
HEADER_BYTES = 64
PAGE_BYTES = 65536
MAX_INLINE_BYTES = PAGE_BYTES - HEADER_BYTES  # 65,472 bytes exact
ECC_GUARD_XOR = 0xA5

FNV1A_OFFSET64 = 0xCBF29CE484222325
FNV1A_PRIME64 = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF

# Opcodes (1:1 mappable to MCP JSON-RPC 2.0)
OP_INIT = 1
OP_LIST = 2
OP_CALL = 3
OP_RESULT = 4
OP_STREAM = 5
OP_CANCEL = 6
OP_ERROR = 7
OP_PING = 8

OP_NAMES = {
    OP_INIT: "INIT",
    OP_LIST: "LIST",
    OP_CALL: "CALL",
    OP_RESULT: "RESULT",
    OP_STREAM: "STREAM",
    OP_CANCEL: "CANCEL",
    OP_ERROR: "ERROR",
    OP_PING: "PING",
}

# Frame flags
FLAG_REF = 0x01
FLAG_UNTRUSTED = 0x02
FLAG_STREAM_MORE = 0x04
FLAG_ERROR = 0x08

# Status / error codes (matches include/stp64.h)
OK = 0
HEALED = 1
ERR_NULL = -1
ERR_ECC_DOUBLE = -2
ERR_MAGIC = -3
ERR_VERSION = -4
ERR_OP = -5
ERR_LEN = -6
ERR_FNV1A = -7
ERR_CAP_DENIED = -8
ERR_TARGET = -9

FRAME_STRUCT = struct.Struct("<8sIIIIQQQQ8s")
_WORD_OFFSETS = (0, 8, 16, 24, 32, 40, 56)
_PARITY_POS = (1, 2, 4, 8, 16, 32, 64)
_DATA_POS = tuple(p for p in range(1, 72) if (p & (p - 1)) != 0)
_POS_TO_BIT = {pos: bit for bit, pos in enumerate(_DATA_POS)}
_PARITY_MASKS = tuple(
    sum(1 << i for i, pos in enumerate(_DATA_POS) if pos & pbit)
    for pbit in _PARITY_POS
)
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class Stp64Error(ValueError):
    """Protocol validation or security gate error carrying an integer code."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def fnv1a64(data: bytes) -> int:
    h = FNV1A_OFFSET64
    for b in data:
        h ^= b
        h = (h * FNV1A_PRIME64) & MASK64
    return h


def _secded72_ham7(val64: int) -> int:
    ham = 0
    for k, mask in enumerate(_PARITY_MASKS):
        if (val64 & mask).bit_count() & 1:
            ham |= 1 << k
    return ham


def _secded72_encode(val64: int) -> int:
    ham = _secded72_ham7(val64)
    p7 = (val64.bit_count() ^ ham.bit_count()) & 1
    return ham | (p7 << 7)


def _secded72_heal(val64: int, ecc_byte: int) -> tuple[int, int, int]:
    """Return (status, healed_val64, healed_ecc_byte). status: 0=clean, 1=healed, -1=double."""
    ham_now = _secded72_ham7(val64)
    syndrome = (ham_now ^ (ecc_byte & 0x7F)) & 0x7F
    overall = (val64.bit_count() ^ ecc_byte.bit_count()) & 1

    if syndrome == 0 and overall == 0:
        return (0, val64, ecc_byte)
    if syndrome != 0 and overall == 0:
        return (-1, val64, ecc_byte)
    if syndrome == 0 and overall == 1:
        return (1, val64, ecc_byte ^ 0x80)
    if (syndrome & (syndrome - 1)) == 0 and syndrome <= 64:
        return (1, val64, ecc_byte ^ syndrome)
    bit_idx = _POS_TO_BIT.get(syndrome)
    if bit_idx is not None:
        return (1, val64 ^ (1 << bit_idx), ecc_byte)
    return (-1, val64, ecc_byte)


def compute_ecc_bytes(header64: bytes) -> bytes:
    if len(header64) != HEADER_BYTES:
        raise Stp64Error(ERR_LEN, f"Expected 64-byte header, got {len(header64)}")
    out = bytearray(8)
    guard = ECC_GUARD_XOR
    for idx, off in enumerate(_WORD_OFFSETS):
        w = struct.unpack_from("<Q", header64, off)[0]
        b = _secded72_encode(w)
        out[idx] = b
        guard ^= b
    out[7] = guard
    return bytes(out)


def encode_target(target: str) -> bytes:
    if len(target) > 8:
        raise Stp64Error(ERR_TARGET, f"Target slot '{target}' exceeds 8 ASCII bytes")
    for ch in target:
        code = ord(ch)
        if code < 0x20 or code > 0x7E:
            raise Stp64Error(ERR_TARGET, f"Target slot contains non-printable or non-ASCII byte: 0x{code:02x}")
    return target.upper().encode("ascii").ljust(8, b"\x00")


def decode_target(raw: bytes) -> str:
    return raw.rstrip(b"\x00").decode("ascii", errors="replace")


@dataclass
class Stp64Frame:
    magic: bytes
    ver: int
    op: int
    flags: int
    length: int
    seq: int
    cap_mask: int
    fnv1a: int
    ecc: int
    target: bytes

    def pack(self) -> bytes:
        return FRAME_STRUCT.pack(
            self.magic,
            self.ver,
            self.op,
            self.flags,
            self.length,
            self.seq,
            self.cap_mask,
            self.fnv1a,
            self.ecc,
            self.target,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "Stp64Frame":
        if len(raw) != HEADER_BYTES:
            raise Stp64Error(ERR_LEN, f"Expected 64-byte header, got {len(raw)}")
        return cls(*FRAME_STRUCT.unpack(raw))

    def to_dict(self) -> dict[str, Any]:
        return {
            "magic": self.magic.decode("ascii", errors="replace"),
            "ver": self.ver,
            "op": self.op,
            "op_name": OP_NAMES.get(self.op, f"UNKNOWN({self.op})"),
            "flags": self.flags,
            "len": self.length,
            "seq": self.seq,
            "cap_mask": f"0x{self.cap_mask:x}",
            "fnv1a": f"0x{self.fnv1a:016x}",
            "ecc": f"0x{self.ecc:016x}",
            "target": decode_target(self.target),
        }


def seal_frame(
    op: int,
    payload: bytes = b"",
    *,
    flags: int = 0,
    seq: int = 0,
    cap_mask: int = 0,
    target: str = "",
) -> tuple[Stp64Frame, bytes]:
    if op < OP_INIT or op > OP_PING:
        raise Stp64Error(ERR_OP, f"Invalid opcode: {op}")
    if len(payload) > MAX_INLINE_BYTES:
        raise Stp64Error(ERR_LEN, f"Payload {len(payload)} exceeds {MAX_INLINE_BYTES} bytes")
    hdr_zero = FRAME_STRUCT.pack(
        MAGIC,
        VERSION,
        op,
        flags,
        len(payload),
        seq & MASK64,
        cap_mask & MASK64,
        fnv1a64(payload),
        0,
        encode_target(target),
    )
    ecc_bytes = compute_ecc_bytes(hdr_zero)
    ecc_word = struct.unpack("<Q", ecc_bytes)[0]
    hdr_bytes = hdr_zero[:48] + ecc_bytes + hdr_zero[56:]
    frame = Stp64Frame.unpack(hdr_bytes)
    assert frame.ecc == ecc_word
    return frame, hdr_bytes + payload


def verify_frame(
    header64: bytes,
    payload: bytes,
    *,
    required_caps: int = 0,
) -> tuple[Stp64Frame, int]:
    """Validate & single-bit-heal header BEFORE checking magic, ver, op, len, caps, fnv1a.

    Returns (frame, healed_bit_count). Raises Stp64Error on any failure.
    """
    if len(header64) != HEADER_BYTES:
        raise Stp64Error(ERR_LEN, f"Expected 64-byte header, got {len(header64)}")
    buf = bytearray(header64)
    ecc_b = bytearray(buf[48:56])
    healed = 0

    for idx, off in enumerate(_WORD_OFFSETS):
        w = struct.unpack_from("<Q", buf, off)[0]
        status, fixed_w, fixed_ecc = _secded72_heal(w, ecc_b[idx])
        if status < 0:
            raise Stp64Error(ERR_ECC_DOUBLE, f"Uncorrectable ECC fault in header word {idx}")
        if status > 0:
            healed += status
            struct.pack_into("<Q", buf, off, fixed_w)
            ecc_b[idx] = fixed_ecc

    expected_guard = ECC_GUARD_XOR
    for idx in range(7):
        expected_guard ^= ecc_b[idx]
    if ecc_b[7] != expected_guard:
        if healed == 0 and (ecc_b[7] ^ expected_guard).bit_count() == 1:
            ecc_b[7] = expected_guard
            healed += 1
        else:
            raise Stp64Error(ERR_ECC_DOUBLE, "Uncorrectable ECC guard mismatch")

    buf[48:56] = ecc_b
    frame = Stp64Frame.unpack(bytes(buf))

    if frame.magic != MAGIC:
        raise Stp64Error(ERR_MAGIC, f"Invalid magic: {frame.magic!r}")
    if frame.ver != VERSION:
        raise Stp64Error(ERR_VERSION, f"Unsupported version: {frame.ver}")
    if frame.op < OP_INIT or frame.op > OP_PING:
        raise Stp64Error(ERR_OP, f"Invalid opcode: {frame.op}")
    if frame.length > MAX_INLINE_BYTES:
        raise Stp64Error(ERR_LEN, f"Header length {frame.length} exceeds {MAX_INLINE_BYTES}")
    if (frame.cap_mask & required_caps) != required_caps:
        raise Stp64Error(ERR_CAP_DENIED, "Caller lacks required capability bits")
    if len(payload) != frame.length:
        raise Stp64Error(ERR_LEN, f"Payload length mismatch: got {len(payload)}, expected {frame.length}")
    if fnv1a64(payload) != frame.fnv1a:
        raise Stp64Error(ERR_FNV1A, "Payload FNV-1a checksum mismatch")
    return frame, healed


def resolve_sandboxed_ref(allowed_root: str | Path, rel_path: str) -> Path:
    """Resolve an indirect STP64_FLAG_REF path strictly inside allowed_root."""
    if not rel_path or "\x00" in rel_path:
        raise Stp64Error(ERR_LEN, "Reference path empty or contains NUL byte")
    if rel_path.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(rel_path):
        raise Stp64Error(ERR_CAP_DENIED, "Absolute or drive-prefixed reference rejected")
    parts = re.split(r"[\\/]+", rel_path)
    if any(p == ".." for p in parts):
        raise Stp64Error(ERR_CAP_DENIED, "Path traversal segment '..' rejected")
    root = Path(allowed_root).resolve()
    candidate = (root / rel_path).resolve()
    if not candidate.is_relative_to(root):
        raise Stp64Error(ERR_CAP_DENIED, "Resolved reference escapes allowed root")
    return candidate


@dataclass
class ToolSpec:
    name: str
    target: str
    caps: int
    description: str
    schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], Any]


def _pipe_read_exact(fd: int, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            raise Stp64Error(ERR_LEN, f"Unexpected EOF on pipe (missing {remaining} byte(s))")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _pipe_write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        step = os.write(fd, view[written:])
        if step <= 0:
            raise Stp64Error(ERR_LEN, "Pipe write returned 0 bytes")
        written += step


class Stp64Server:
    """Lightweight in-process or bridged stp64 tool registry."""

    def __init__(self, name: str = "stp64-server", version: str = "0.1.1", *, debug: bool = False):
        self.name = name
        self.version = version
        self.debug = debug
        self.last_call_flags = 0
        self._by_name: dict[str, ToolSpec] = {}
        self._by_target: dict[str, ToolSpec] = {}

    def tool(
        self,
        name: str,
        *,
        target: str | None = None,
        caps: int = 0,
        description: str = "",
        schema: dict[str, Any] | None = None,
    ) -> Callable[[Callable[[dict[str, Any]], Any]], Callable[[dict[str, Any]], Any]]:
        if target is None and len(name) > 8:
            raise ValueError(f"Tool name '{name}' exceeds 8 chars; specify an explicit <=8-char target=")
        slot = decode_target(encode_target(name if target is None else target))
        if slot in self._by_target:
            raise ValueError(f"Duplicate target slot: {slot}")

        def decorator(fn: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], Any]:
            spec = ToolSpec(
                name=name,
                target=slot,
                caps=caps,
                description=description,
                schema=schema or {"type": "object", "properties": {}},
                handler=fn,
            )
            self._by_name[name] = spec
            self._by_target[slot] = spec
            return fn

        return decorator

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": s.name,
                "target": s.target,
                "caps": s.caps,
                "description": s.description,
                "inputSchema": s.schema,
            }
            for s in self._by_name.values()
        ]

    def target_for_name(self, name: str) -> str:
        spec = self._by_name.get(name)
        if spec is None:
            raise Stp64Error(ERR_OP, f"Unknown tool: {name}")
        return spec.target

    def dispatch_wire(self, wire: bytes) -> bytes:
        if len(wire) < HEADER_BYTES:
            _, err_wire = seal_frame(OP_ERROR, b"truncated header", flags=FLAG_ERROR, target="ERR")
            return err_wire
        hdr = wire[:HEADER_BYTES]
        body = wire[HEADER_BYTES:]
        req_seq = 0
        safe_target = "ERR"
        try:
            # First pass verifies ECC, magic, ver, op, bounds, fnv1a (caps checked per-tool below)
            frame, _ = verify_frame(hdr, body, required_caps=0)
            req_seq = frame.seq
            self.last_call_flags = frame.flags
            raw_t = decode_target(frame.target)
            if 1 <= len(raw_t) <= 8 and all(0x20 <= ord(c) <= 0x7E for c in raw_t):
                safe_target = raw_t.upper()

            if frame.op == OP_PING:
                _, resp = seal_frame(OP_PING, b"", seq=req_seq, cap_mask=frame.cap_mask, target="PONG")
                return resp
            if frame.op == OP_INIT:
                info = json.dumps({"server": self.name, "version": self.version, "protocol": "STP64V01"}).encode("utf-8")
                _, resp = seal_frame(OP_RESULT, info, seq=req_seq, cap_mask=frame.cap_mask, target="INIT")
                return resp
            if frame.op == OP_LIST:
                listing = json.dumps(self.list_tools(), separators=(",", ":")).encode("utf-8")
                _, resp = seal_frame(OP_RESULT, listing, seq=req_seq, cap_mask=frame.cap_mask, target="LIST")
                return resp
            if frame.op == OP_CALL:
                slot = decode_target(frame.target).upper()
                spec = self._by_target.get(slot)
                if spec is None:
                    raise Stp64Error(ERR_OP, f"Unknown target slot: {slot}")
                if (frame.cap_mask & spec.caps) != spec.caps:
                    raise Stp64Error(ERR_CAP_DENIED, f"Tool '{slot}' requires caps 0x{spec.caps:x}")
                args = json.loads(body.decode("utf-8")) if body else {}
                out = spec.handler(args)
                out_bytes = out if isinstance(out, bytes) else json.dumps(out, separators=(",", ":")).encode("utf-8")
                _, resp = seal_frame(OP_RESULT, out_bytes, seq=req_seq, cap_mask=frame.cap_mask, target=slot)
                return resp
            raise Stp64Error(ERR_OP, f"Unsupported request opcode: {frame.op}")
        except Stp64Error as exc:
            msg = f"{exc.code}:{exc}".encode("utf-8")[:MAX_INLINE_BYTES]
            _, resp = seal_frame(OP_ERROR, msg, flags=FLAG_ERROR, seq=req_seq, target=safe_target)
            return resp
        except Exception as exc:
            detail = f"{type(exc).__name__}:{exc}" if self.debug else "internal tool error"
            msg = detail.encode("utf-8")[:MAX_INLINE_BYTES]
            _, resp = seal_frame(OP_ERROR, msg, flags=FLAG_ERROR, seq=req_seq, target=safe_target)
            return resp


class Stp64Client:
    """Thin client wrapper for calling an stp64 server over any byte transport."""

    def __init__(self, send_fn: Callable[[bytes], bytes], *, cap_mask: int = 0):
        self._send = send_fn
        self._cap_mask = cap_mask
        self._seq = 0

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def ping(self) -> Stp64Frame:
        seq = self._next_seq()
        _, wire = seal_frame(OP_PING, b"", seq=seq, cap_mask=self._cap_mask, target="PING")
        resp = self._send(wire)
        frame, _ = verify_frame(resp[:HEADER_BYTES], resp[HEADER_BYTES:])
        if frame.seq != seq:
            raise Stp64Error(ERR_OP, f"Response seq mismatch: expected {seq}, got {frame.seq}")
        return frame

    def call(self, target: str, args: dict[str, Any], *, cap_mask: int | None = None) -> tuple[Stp64Frame, bytes]:
        seq = self._next_seq()
        payload = json.dumps(args, separators=(",", ":")).encode("utf-8")
        _, wire = seal_frame(
            OP_CALL,
            payload,
            seq=seq,
            cap_mask=self._cap_mask if cap_mask is None else cap_mask,
            target=target,
        )
        resp = self._send(wire)
        frame, _ = verify_frame(resp[:HEADER_BYTES], resp[HEADER_BYTES:])
        if frame.seq != seq:
            raise Stp64Error(ERR_OP, f"Response seq mismatch: expected {seq}, got {frame.seq}")
        return frame, resp[HEADER_BYTES:]


class Stp64MmapPageTransport:
    """Single 64 KiB anonymous shared-memory page transport for zero-copy local IPC."""

    def __init__(self, server: Stp64Server):
        self._server = server
        self._mm = mmap.mmap(-1, PAGE_BYTES)

    def send(self, wire: bytes) -> bytes:
        if len(wire) > PAGE_BYTES:
            raise Stp64Error(ERR_LEN, f"Wire frame {len(wire)} exceeds 64 KiB page")
        self._mm.seek(0)
        self._mm.write(wire)
        self._mm.seek(0)
        req = self._mm.read(len(wire))
        resp = self._server.dispatch_wire(req)
        self._mm.seek(0)
        self._mm.write(resp)
        self._mm.seek(0)
        return self._mm.read(len(resp))

    def close(self) -> None:
        self._mm.close()

    def __enter__(self) -> "Stp64MmapPageTransport":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class Stp64PipeTransport:
    """Anonymous OS pipe transport for same-process loopback testing."""

    def __init__(self, server: Stp64Server):
        self._server = server
        self._rfd, self._wfd = os.pipe()

    def _roundtrip(self, data: bytes) -> bytes:
        if len(data) <= 4096:
            _pipe_write_all(self._wfd, data)
            return _pipe_read_exact(self._rfd, len(data))
        writer_err: list[BaseException] = []

        def _writer() -> None:
            try:
                _pipe_write_all(self._wfd, data)
            except BaseException as exc:
                writer_err.append(exc)

        t = threading.Thread(target=_writer, daemon=True)
        t.start()
        got = _pipe_read_exact(self._rfd, len(data))
        t.join(timeout=10.0)
        if writer_err:
            raise writer_err[0]
        return got

    def send(self, wire: bytes) -> bytes:
        if len(wire) > PAGE_BYTES:
            raise Stp64Error(ERR_LEN, f"Wire frame {len(wire)} exceeds 64 KiB page")
        req = self._roundtrip(wire)
        resp = self._server.dispatch_wire(req)
        return self._roundtrip(resp)

    def close(self) -> None:
        os.close(self._rfd)
        os.close(self._wfd)

    def __enter__(self) -> "Stp64PipeTransport":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _cmd_selftest() -> int:
    payload = b"hello stp64"
    _, wire = seal_frame(OP_CALL, payload, seq=42, cap_mask=0x09, target="ECHO")
    frame, healed = verify_frame(wire[:HEADER_BYTES], payload, required_caps=0x09)
    assert healed == 0 and frame.op == OP_CALL and frame.seq == 42

    for byte_idx in range(HEADER_BYTES):
        for bit_idx in range(8):
            mut = bytearray(wire[:HEADER_BYTES])
            mut[byte_idx] ^= 1 << bit_idx
            hf, hcount = verify_frame(bytes(mut), payload, required_caps=0x09)
            assert hcount == 1 and hf.pack() == wire[:HEADER_BYTES]

    print("[PASS] stp64 selftest: clean round-trip + 512/512 single-bit header heals")
    print(f"VECTOR_HEX={wire[:HEADER_BYTES].hex()}")
    return 0


def _cmd_inspect(hex_str: str) -> int:
    cleaned = "".join(hex_str.split())
    raw = bytes.fromhex(cleaned)
    if len(raw) < HEADER_BYTES:
        raise SystemExit(f"Need at least {HEADER_BYTES} bytes ({HEADER_BYTES * 2} hex chars), got {len(raw)}")
    hdr, body = raw[:HEADER_BYTES], raw[HEADER_BYTES:]
    try:
        frame, healed = verify_frame(hdr, body)
        status = "HEALED" if healed else "OK"
        err = None
    except Stp64Error as exc:
        frame = Stp64Frame.unpack(hdr)
        healed = 0
        status = "ERROR"
        err = f"{exc.code}:{exc}"
    report = {"status": status, "healed_bits": healed, "error": err, "frame": frame.to_dict()}
    print(json.dumps(report, indent=2))
    return 0 if err is None else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="stp64", description="stp64 v0.1.1 CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest", help="Run built-in protocol & 512-bit ECC self-test")
    pi = sub.add_parser("inspect", help="Decode and verify a hex-encoded stp64 frame")
    pi.add_argument("hex", help="Hex string (at least 128 hex chars for 64B header)")
    args = p.parse_args(argv)
    if args.cmd == "selftest":
        return _cmd_selftest()
    if args.cmd == "inspect":
        return _cmd_inspect(args.hex)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
