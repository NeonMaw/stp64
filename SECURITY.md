# Security Policy & Threat Model (`stp64 v0.1.1`)

Copyright 2026 Neon Maw LLC — https://neonmaw.org

## 1. Clear Cryptographic Boundary (Read First)

**`FNV-1a` and `SECDED(72,64)` are NOT cryptographic authentication primitives.**

- **`SECDED(72,64)`** detects/heals accidental single-bit flips and rejects double-bit corruption in memory/pipes.
- **`FNV-1a` (64-bit)** detects accidental truncation or bit errors in payload bytes.
- **Neither protects against an active adversary** who can craft or modify frames. For untrusted IPC or cross-host boundaries, wrap `stp64` in authenticated transport (TLS/mTLS, Noise, or keyed HMAC-SHA256 / AEAD — scheduled as a first-class feature for `v1.0`).

## 2. Mitigations Implemented in `v0.1.1`

1. **`O(1)` Header Bounds Validation:**
   `magic`, `ver`, `op`, and `len <= 65472` (`STP64_MAX_INLINE_BYTES`) are verified in constant time **before** reading or allocating payload memory, eliminating deeply nested JSON recursion bombs and ad-hoc substring parsing bugs.
2. **Fail-Closed Least-Privilege Capability Mask (`cap_mask`):**
   Handlers declare required capability bits; callers lacking any required bit (`(frame_cap & required_cap) != required_cap`) are rejected immediately with `STP64_ERR_CAP_DENIED` prior to tool execution.
3. **Sandboxed Indirect References (`STP64_FLAG_REF`):**
   `resolve_sandboxed_ref(allowed_root, rel_path)` enforces:
   - non-empty UTF-8 path, zero NUL bytes
   - no absolute paths (`/`, `\`) or Windows drive prefixes (`C:`)
   - no `..` path segments (POSIX or Windows separators)
   - canonical `Path.resolve()` containment inside `allowed_root.resolve()` (blocking symlink escapes)
4. **ECC-First Raw-Wire Verification:**
   `stp64_wire_verify()` validates/heals header ECC on a local copy **before** trusting `magic`, `ver`, `len`, `cap_mask`, or `fnv1a`, writing `*out_frame` only when every gate passes and failing closed on any multi-bit error.
5. **Fail-Closed MCP Bridge & Untrusted Input Marking:**
   `serve_stdio()` and `handle_mcp_message()` default to `caller_caps=0`, enforce bounded `Content-Length` reads (`DEFAULT_MAX_MCP_BYTES`), return JSON-RPC `-32700` on malformed JSON, and mark bridged `tools/call` frames with `STP64_FLAG_UNTRUSTED` (`0x02`).
6. **Error Correlation & Exception Sanitization:**
   `OP_ERROR` responses preserve caller `seq` and return a generic `internal tool error` payload for unhandled exceptions unless `debug=True` is explicitly enabled.

## 3. Out-of-Scope / Scheduled for `v1.0`

- OS-enforced local IPC ACLs (Windows current-user SID DACLs on named pipes/shared memory; POSIX `0600` sockets)
- Keyed per-session HMAC-SHA256 / ChaCha20-Poly1305 message authentication
- Continuous libFuzzer / OSS-Fuzz corpus and signed SBOM attestations
- Replay protection for non-local transports (local `seq` is advisory until keyed transport is attached)

## 4. Reporting a Vulnerability

Please report suspected security issues privately to `opensource@neonmaw.org` with a minimal reproduction case and affected commit/version. Do not open public issues with exploit payloads prior to coordination.
