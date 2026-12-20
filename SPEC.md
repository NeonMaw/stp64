# stp64 Wire Specification (`v0.1.1`)

Copyright 2026 Neon Maw LLC — Licensed under Apache-2.0.

## 1. Design Principles

1. **Fixed L1 Cache-Line Header:** Every frame begins with an exact `64`-byte little-endian header (`8 × uint64_t`), avoiding string-scanning parsers on the hot path.
2. **Natural Alignment:** Field ordering requires zero `#pragma pack` across C89, C99, C11, C++, LLP64, and LP64 targets.
3. **Fail-Closed Dispatch:** Header ECC, `magic`, `ver`, payload length bounds (`0..65472`), and caller `cap_mask` are validated before reading or dispatching any payload.
4. **MCP Coexistence:** External hosts speaking JSON-RPC 2.0 (MCP) attach through a stateless bridge shim without altering core tool handlers.

## 2. Header Fields (`STP64V01`)

All multi-byte integers are **little-endian**.

| Byte Offset | Word Index | C Type | Field | Constraints |
|---:|---:|---|---|---|
| `0..7` | `w[0]` | `uint8_t[8]` | `magic` | Exact ASCII `"STP64V01"` |
| `8..11` | `w[1]` lo | `uint32_t` | `ver` | `1` (`STP64_VERSION`) |
| `12..15` | `w[1]` hi | `uint32_t` | `op` | `1..8` (Section 3) |
| `16..19` | `w[2]` lo | `uint32_t` | `flags` | Bitmask (Section 4) |
| `20..23` | `w[2]` hi | `uint32_t` | `len` | `0 <= len <= 65472` |
| `24..31` | `w[3]` | `uint64_t` | `seq` | Monotonic correlation ID |
| `32..39` | `w[4]` | `uint64_t` | `cap_mask` | Caller/required capability bitmask |
| `40..47` | `w[5]` | `uint64_t` | `fnv1a` | FNV-1a 64-bit of payload bytes (`0xcbf29ce484222325` if `len == 0`) |
| `48..55` | `w[6]` | `uint64_t` | `ecc` | 8-byte `SECDED(72,64)` field (Section 5) |
| `56..63` | `w[7]` | `char[8]` | `target` | Printable ASCII (`0x20..0x7E`), `<= 8` bytes, uppercased, NUL-padded (`STP64_ERR_TARGET = -9` otherwise) |

## 3. Opcodes & 1:1 MCP Mapping

| Value | Symbol | Direction | MCP JSON-RPC 2.0 Equivalent |
|---:|---|---|---|
| `1` | `STP64_OP_INIT` | Both | `initialize` |
| `2` | `STP64_OP_LIST` | Both | `tools/list` |
| `3` | `STP64_OP_CALL` | Client → Server | `tools/call` |
| `4` | `STP64_OP_RESULT` | Server → Client | JSON-RPC `result` |
| `5` | `STP64_OP_STREAM` | Server → Client | Chunked progress / stream notification |
| `6` | `STP64_OP_CANCEL` | Client → Server | `notifications/cancelled` |
| `7` | `STP64_OP_ERROR` | Server → Client | JSON-RPC `error` |
| `8` | `STP64_OP_PING` | Both | `ping` |

## 4. Flags

| Bit | Symbol | Meaning |
|---:|---|---|
| `0x01` | `STP64_FLAG_REF` | Payload carries a canonical reference descriptor instead of inline binary bytes |
| `0x02` | `STP64_FLAG_UNTRUSTED` | Payload originated from an external/untrusted source |
| `0x04` | `STP64_FLAG_STREAM_MORE` | Additional `STP64_OP_STREAM` frames follow for `seq` |
| `0x08` | `STP64_FLAG_ERROR` | Payload carries a diagnostic error message |

## 5. 7-Word `SECDED(72,64)` Header ECC

`ecc` byte indices `0..6` protect the 7 non-`ecc` 64-bit little-endian words:

```text
pw[0]=w[0] (magic), pw[1]=w[1] (ver|op), pw[2]=w[2] (flags|len),
pw[3]=w[3] (seq),   pw[4]=w[4] (cap_mask), pw[5]=w[5] (fnv1a),
pw[6]=w[7] (target)
```

For each 64-bit word `d`:
- Data bit `i ∈ [0..63]` maps to the `i`-th non-power-of-two codeword position `pos[i] ∈ [1..71]` (`3, 5, 6, 7, 9..15, 17..31, 33..63, 65..71`).
- Hamming parity bit `k ∈ [0..6]` (`pbit = 1 << k`) is the XOR of all data bits `i` where `(pos[i] & pbit) != 0`.
- `ham7 = p0 | (p1 << 1) | ... | (p6 << 6)`.
- Overall even-parity bit `p7 = (popcount64(d) ^ popcount8(ham7)) & 1`.
- `ecc_b[m] = ham7 | (p7 << 7)`.
- Guard byte `ecc_b[7] = ecc_b[0] ^ ecc_b[1] ^ ecc_b[2] ^ ecc_b[3] ^ ecc_b[4] ^ ecc_b[5] ^ ecc_b[6] ^ 0xA5`.

Decode rules per word `m ∈ [0..6]`:
- `syndrome == 0 && overall == 0`: clean.
- `syndrome != 0 && overall == 0`: uncorrectable double-bit fault → return `STP64_ERR_ECC_DOUBLE`.
- `syndrome == 0 && overall == 1`: single-bit flip in `p7` → flip `ecc_b[m] ^= 0x80` and count heal.
- `syndrome != 0 && overall == 1`:
  - `syndrome` is a power of two `<= 64`: flip `ecc_b[m] ^= syndrome` and count heal.
  - `syndrome <= 71`: flip data bit `i` where `pos[i] == syndrome` in `pw[m]` and count heal.
  - `syndrome > 71`: multi-bit corruption → return `STP64_ERR_ECC_DOUBLE`.

On the guard byte (`ecc_b[7]`): mismatch when `healed_count == 0` signals `STP64_ERR_ECC_DOUBLE`; when one of `ecc_b[0..6]` was healed cleanly, recomputing `ecc_b[7]` restores the guard byte.

## 6. Payload Checksum & Reference Sandboxing

- `fnv1a` is **64-bit FNV-1a** (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`) over payload bytes `[0..len-1]`.
- When `STP64_FLAG_REF` is set, receivers **must** treat the descriptor path strictly as relative to a configured allowlisted root directory and reject NUL bytes, absolute paths, drive prefixes, `..` traversal, and symlink escapes.
