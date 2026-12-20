# stp64 — Structured Tool Protocol (64-Byte Wire Frame)

`stp64` is a minimal, zero-dependency wire protocol and adapter kit for local AI tool execution, built around a fixed **64-byte L1 cache-line header** (`STP64V01`), compile-time ABI verification, fail-closed capability bitmasks, 7-word `SECDED(72,64)` header error recovery, and a drop-in JSON-RPC 2.0 (MCP) compatibility shim.

- **License:** [Apache-2.0](LICENSE) (`Copyright 2026 Neon Maw LLC`, https://neonmaw.org)
- **Release Status:** **`v0.1.1` — Milestone 1 (Hardened Core Wire Contract + DX Shim)**
- **Dependencies:** Zero third-party dependencies (pure C99/C89 header + Python 3.10+ stdlib)

> [!IMPORTANT]
> **Explicit Maturity Statement (No Ambiguity):** `v0.1.1` is **Milestone 1**, engineered on an enterprise-oriented track from day one. It is **not** yet claimed as a full production enterprise deployment. The matrix below states plainly what is verified today versus what is scheduled for `v1.0`.

## Release & Enterprise Readiness Matrix

| Capability | Status in `v0.1.1` | Scheduled for `v1.0` |
|---|---|---|
| Fixed `64 B` naturally aligned C header (`0 B` padding, static assert) | Verified (`include/stp64.h`) | Frozen ABI |
| Strict `O(1)` header bounds (`len <= 65472`) before payload read | Verified (C + Python) | Hardened + fuzz corpus |
| Fail-closed 64-bit `cap_mask` least-privilege gate | Verified (C + Python) | Per-tool policy files |
| 7-word `SECDED(72,64)` single-bit heal / double-bit reject (`512/512` bits) | Verified (C + Python) | SIMD / branchless fast path |
| `FNV-1a` 64-bit payload integrity check (non-cryptographic) | Verified (C + Python) | Retained for corruption detection |
| Sandboxed `STP64_FLAG_REF` path resolver (blocks traversal & symlink escape) | Verified (Python) | Descriptor handle tables |
| Drop-in JSON-RPC 2.0 (MCP) bridge (`Content-Length` + newline JSON, fail-closed `caller_caps=0`) | Verified (`python/stp64_mcp_bridge.py`) | Bidirectional proxy binary |
| `64 KiB` shared-memory page transport (`mmap`) + OS pipe transport | Verified (Python) | Named-pipe / `AF_UNIX` native C |
| Windows current-user SID DACLs / POSIX `0600` IPC ACLs | Planned | Required for `v1.0` |
| Keyed HMAC-SHA256 / AEAD auth for untrusted or cross-host hops | Planned | Required for `v1.0` |
| Continuous libFuzzer / OSS-Fuzz + ASan/UBSan CI history | CI template included | Required for `v1.0` |
| Signed releases & SPDX SBOM attestation | Planned | Required for `v1.0` |

## 64-Byte Frame Layout (`STP64V01`)

```text
Offset  Size  Field      Description
------  ----  ---------  -------------------------------------------------
0..7     8 B  magic      ASCII "STP64V01"
8..11    4 B  ver        Protocol version (1)
12..15   4 B  op         1=INIT 2=LIST 3=CALL 4=RESULT 5=STREAM 6=CANCEL 7=ERROR 8=PING
16..19   4 B  flags      0x01=REF 0x02=UNTRUSTED 0x04=STREAM_MORE 0x08=ERROR
20..23   4 B  len        Trailing payload byte length (0..65472 inline)
24..31   8 B  seq        Monotonic request/response correlation ID
32..39   8 B  cap_mask   64-bit least-privilege capability bitmask
40..47   8 B  fnv1a      64-bit FNV-1a checksum of payload bytes
48..55   8 B  ecc        7-word SECDED(72,64) parity bytes + XOR guard byte
56..63   8 B  target     8-byte ASCII tool slot (NUL-padded)
```

Total header: **64 bytes exact**, naturally aligned on both LLP64 (Windows) and LP64 (Linux/macOS) with **zero `#pragma pack`**.
Inline frame page budget: `65,536 - 64 = 65,472` bytes exact inside one `64 KiB` memory page.

## 30-Second Quickstart

### Pure C (Single Header)

```c
#include "stp64.h"

unsigned char wire[STP64_HEADER_BYTES];
Stp64Frame frame;
stp64_frame_seal(&frame, STP64_OP_CALL, 0U, 1ULL, 0x01ULL, "ECHO", payload, payload_len);
stp64_frame_pack(wire, &frame);
```

Compile and run the C test suite (exhaustively tests all `512` single-bit header heals, double-bit rejections, bounds, capabilities, and field offsets):

```sh
gcc -std=c99 -Wall -Wextra -Werror -Iinclude tests/test_stp64.c -o build/test_stp64 && ./build/test_stp64
```

### Python 3.10+ (Zero Dependencies)

```sh
python python/stp64.py selftest
python -m unittest discover -s tests -v
python examples/echo_tool.py --demo
python bench/bench_stp64.py --iters 20000
```

Run the example tool server behind the drop-in MCP JSON-RPC 2.0 stdio bridge:

```sh
python examples/echo_tool.py --mcp-stdio
```

## Benchmarks (`bench/bench_stp64.py`)

Measured on Windows x64, Python 3.12 (`--iters 20000`, updated on final local verification run):

| Workload | Baseline | `stp64` | Result |
|---|---|---|---|
| Framing round-trip (`JSON-RPC 2.0` vs `64 B` binary) | `4,328.0 ns` (`135 B`) | `539.8 ns` (`86 B`) | **`8.02×` faster, `36.3%` smaller** |
| Local IPC (`OS pipe` vs `64 KiB mmap` page, `192 B` frame) | `0.914 µs/op` | `0.151 µs/op` | **`6.04×` faster** |
| Binary asset (`780 KB` base64-in-JSON vs `STP64_FLAG_REF`) | `1,040,045 B` (`+33.34%`, `4.03 ms`) | `84 B` (`0%` bloat, `0.0275 ms`) | **`99.99%` smaller descriptor** |

Run `python bench/bench_stp64.py --iters 20000` locally to reproduce on your hardware.

## Changelog

- **`v0.1.1` (Hardening Pass):**
  - Default `serve_stdio()` and `handle_mcp_message()` `caller_caps` to `0` (fail-closed least privilege).
  - Bound `Content-Length` headers (`DEFAULT_MAX_MCP_BYTES`), cap header line count, and return JSON-RPC `-32700` Parse Error on malformed payloads instead of crashing.
  - Stamp bridged external MCP `tools/call` frames with `STP64_FLAG_UNTRUSTED`.
  - Preserve `seq` on `OP_ERROR` frames and sanitize unhandled exceptions (`internal tool error` unless `debug=True`).
  - Reject overlong (`> 8` byte) or non-printable `target` slots (`STP64_ERR_TARGET = -9`) and normalize ASCII case consistently across C and Python.
  - Add `_pipe_read_exact` / `_pipe_write_all` (with deadlock-free loopback threading above `4 KiB`) in `Stp64PipeTransport`.
  - Add fail-closed `stp64_wire_verify()` and `static const` `SECDED(72,64)` parity/syndrome lookup tables in `include/stp64.h`.
  - Add symlink-escape, bridge hardening, target validation, and `32 KiB` pipe transport unit tests.
- **`v0.1.0` (Milestone 1):** Initial clean-room 64-byte frame contract, `SECDED(72,64)`, Python SDK, MCP shim, benchmarks, and CI template.

## Documentation

- [SPEC.md](SPEC.md) — Exact byte layout, opcodes, `SECDED(72,64)` math, and 1:1 MCP mapping
- [SECURITY.md](SECURITY.md) — Threat model, non-crypto vs crypto boundaries, and disclosure policy
- [NOTICE](NOTICE) — Copyright and trademark attribution

## Repository Layout

```text
stp64/
├── include/stp64.h            # Single-header pure-C library
├── python/stp64.py            # Pure-stdlib SDK, transports, sandboxed ref helper, CLI
├── python/stp64_mcp_bridge.py # Drop-in stateless JSON-RPC 2.0 (MCP) shim
├── examples/echo_tool.py      # Minimal tool server (--demo / --mcp-stdio)
├── tests/test_stp64.c         # Exhaustive C unit test suite
├── tests/test_stp64.py        # Python interop, security, and MCP bridge tests
├── bench/bench_stp64.py       # Reproducible micro-benchmark suite
└── docs/ci.yml.example        # GCC/Clang (ASan/UBSan), MSVC (/W4 /WX), Python CI template
```
