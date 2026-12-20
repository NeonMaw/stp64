# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Neon Maw LLC (https://neonmaw.org)
"""Reproducible micro-benchmark: JSON-RPC 2.0 vs stp64 v0.1.0."""

from __future__ import annotations

import argparse
import base64
import json
import mmap
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))

import stp64


def bench_framing(iters: int) -> dict:
    payload = b"keyword=example_lookup"
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup", "arguments": {"k": "example_lookup"}}}

    t0 = time.perf_counter_ns()
    json_len = 0
    for i in range(iters):
        rpc["id"] = i
        body = json.dumps(rpc, separators=(",", ":")).encode("utf-8")
        frame = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        json_len = len(frame)
        sep = frame.index(b"\r\n\r\n") + 4
        _ = json.loads(frame[sep:])
    t1 = time.perf_counter_ns()

    t2 = time.perf_counter_ns()
    bin_len = 0
    for i in range(iters):
        hdr = stp64.FRAME_STRUCT.pack(stp64.MAGIC, stp64.VERSION, stp64.OP_CALL, 0, len(payload), i, 1, 0, 0, b"LOOKUP\x00\x00")
        frame = hdr + payload
        bin_len = len(frame)
        _ = stp64.Stp64Frame.unpack(frame[:64])
    t3 = time.perf_counter_ns()

    json_ns = (t1 - t0) / iters
    bin_ns = (t3 - t2) / iters
    return {
        "json_ns": round(json_ns, 1),
        "bin_ns": round(bin_ns, 1),
        "speedup": round(json_ns / bin_ns, 2),
        "json_bytes": json_len,
        "bin_bytes": bin_len,
        "wire_reduction_pct": round((1.0 - bin_len / json_len) * 100.0, 1),
    }


def bench_transport(iters: int) -> dict:
    msg = b"X" * 128
    _, frame = stp64.seal_frame(stp64.OP_CALL, msg, seq=1, cap_mask=1, target="PING")
    flen = len(frame)

    rfd, wfd = os.pipe()
    try:
        t0 = time.perf_counter_ns()
        for _ in range(iters):
            os.write(wfd, frame)
            _ = os.read(rfd, flen)
        t1 = time.perf_counter_ns()
    finally:
        os.close(rfd)
        os.close(wfd)

    mm = mmap.mmap(-1, stp64.PAGE_BYTES)
    try:
        t2 = time.perf_counter_ns()
        for _ in range(iters):
            mm.seek(0)
            mm.write(frame)
            mm.seek(0)
            _ = mm.read(flen)
        t3 = time.perf_counter_ns()
    finally:
        mm.close()

    pipe_us = ((t1 - t0) / iters) / 1000.0
    mmap_us = ((t3 - t2) / iters) / 1000.0
    return {
        "pipe_us": round(pipe_us, 3),
        "mmap_us": round(mmap_us, 3),
        "speedup": round(pipe_us / mmap_us, 2),
        "frame_bytes": flen,
    }


def bench_ref_vs_base64(size_bytes: int = 780_000) -> dict:
    raw = os.urandom(size_bytes)
    t0 = time.perf_counter_ns()
    b64 = base64.b64encode(raw).decode("ascii")
    jwrap = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"data": b64}}, separators=(",", ":")).encode("utf-8")
    t1 = time.perf_counter_ns()

    desc = f"asset.bin|len={size_bytes}".encode("utf-8")
    t2 = time.perf_counter_ns()
    _, ref_wire = stp64.seal_frame(stp64.OP_RESULT, desc, flags=stp64.FLAG_REF, seq=1, cap_mask=1, target="REFASSET")
    t3 = time.perf_counter_ns()

    return {
        "raw_bytes": size_bytes,
        "b64_json_bytes": len(jwrap),
        "bloat_pct": round((len(jwrap) - size_bytes) / size_bytes * 100.0, 2),
        "b64_ms": round((t1 - t0) / 1e6, 2),
        "ref_wire_bytes": len(ref_wire),
        "ref_ms": round((t3 - t2) / 1e6, 4),
    }


def main() -> int:
    p = argparse.ArgumentParser(description="stp64 reproducible micro-benchmarks")
    p.add_argument("--iters", type=int, default=20000)
    p.add_argument("--quick", action="store_true")
    args = p.parse_args()
    iters = 2000 if args.quick else args.iters

    out = {
        "iters": iters,
        "framing": bench_framing(iters),
        "transport": bench_transport(iters),
        "ref_vs_base64": bench_ref_vs_base64(),
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
