/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Neon Maw LLC (https://neonmaw.org) */
/* stp64 — Structured Tool Protocol (64-Byte Cache-Line Wire Framing), v0.1.1 */

#ifndef STP64_H
#define STP64_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
#define STP64_INLINE static inline
#elif defined(_MSC_VER)
#define STP64_INLINE static __inline
#else
#define STP64_INLINE static
#endif

#define STP64_MAGIC_STR         "STP64V01"
#define STP64_VERSION           1U
#define STP64_HEADER_BYTES      64U
#define STP64_PAGE_BYTES        65536U
#define STP64_MAX_INLINE_BYTES  65472U
#define STP64_ECC_GUARD_XOR     0xA5U

#define STP64_FNV1A_OFFSET64    14695981039346656037ULL /* 0xcbf29ce484222325 */
#define STP64_FNV1A_PRIME64     1099511628211ULL        /* 0x100000001b3      */

/* Opcodes (1:1 mappable to MCP JSON-RPC 2.0) */
enum {
    STP64_OP_INIT   = 1U,
    STP64_OP_LIST   = 2U,
    STP64_OP_CALL   = 3U,
    STP64_OP_RESULT = 4U,
    STP64_OP_STREAM = 5U,
    STP64_OP_CANCEL = 6U,
    STP64_OP_ERROR  = 7U,
    STP64_OP_PING   = 8U
};

/* Frame flags */
enum {
    STP64_FLAG_REF         = 0x01U,
    STP64_FLAG_UNTRUSTED   = 0x02U,
    STP64_FLAG_STREAM_MORE = 0x04U,
    STP64_FLAG_ERROR       = 0x08U
};

/* Status and error codes */
enum {
    STP64_OK             = 0,
    STP64_HEALED         = 1,
    STP64_ERR_NULL       = -1,
    STP64_ERR_ECC_DOUBLE = -2,
    STP64_ERR_MAGIC      = -3,
    STP64_ERR_VERSION    = -4,
    STP64_ERR_OP         = -5,
    STP64_ERR_LEN        = -6,
    STP64_ERR_FNV1A      = -7,
    STP64_ERR_CAP_DENIED = -8,
    STP64_ERR_TARGET     = -9
};

/* Exact 64-byte L1 cache-line header; zero implicit padding, no pragma pack. */
typedef struct Stp64Frame {
    uint8_t  magic[8];
    uint32_t ver;
    uint32_t op;
    uint32_t flags;
    uint32_t len;
    uint64_t seq;
    uint64_t cap_mask;
    uint64_t fnv1a;
    uint64_t ecc;
    char     target[8];
} Stp64Frame;

typedef char Stp64StaticAssert64[(sizeof(Stp64Frame) == 64U) ? 1 : -1];

STP64_INLINE uint32_t stp64_load_le32(const uint8_t* p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

STP64_INLINE uint64_t stp64_load_le64(const uint8_t* p) {
    return ((uint64_t)stp64_load_le32(p)) |
           ((uint64_t)stp64_load_le32(p + 4) << 32);
}

STP64_INLINE void stp64_store_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

STP64_INLINE void stp64_store_le64(uint8_t* p, uint64_t v) {
    stp64_store_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    stp64_store_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

STP64_INLINE uint64_t stp64_fnv1a64(const void* data, size_t len) {
    const uint8_t* bytes = (const uint8_t*)data;
    uint64_t h = STP64_FNV1A_OFFSET64;
    size_t i;
    if (!bytes && len > 0U) {
        return STP64_FNV1A_OFFSET64;
    }
    for (i = 0U; i < len; ++i) {
        h ^= (uint64_t)bytes[i];
        h *= STP64_FNV1A_PRIME64;
    }
    return h;
}

STP64_INLINE unsigned int stp64_popcount64(uint64_t v) {
    unsigned int c = 0U;
    while (v != 0ULL) {
        v &= (v - 1ULL);
        ++c;
    }
    return c;
}

STP64_INLINE unsigned int stp64_popcount8(uint8_t v) {
    unsigned int c = 0U;
    while (v != 0U) {
        v = (uint8_t)(v & (uint8_t)(v - 1U));
        ++c;
    }
    return c;
}

STP64_INLINE uint8_t stp64_secded72_ham7(uint64_t d) {
    static const uint64_t STP64_PARITY_MASKS[7] = {
        0xAB55555556AAAD5BULL,
        0xCD9999999B33366DULL,
        0xF1E1E1E1E3C3C78EULL,
        0x01FE01FE03FC07F0ULL,
        0x01FFFE0003FFF800ULL,
        0x01FFFFFFFC000000ULL,
        0xFE00000000000000ULL
    };
    uint8_t ham = 0U;
    unsigned int k;
    for (k = 0U; k < 7U; ++k) {
        if ((stp64_popcount64(d & STP64_PARITY_MASKS[k]) & 1U) != 0U) {
            ham = (uint8_t)(ham | (uint8_t)(1U << k));
        }
    }
    return ham;
}

STP64_INLINE uint8_t stp64_secded72_encode(uint64_t d) {
    uint8_t ham = stp64_secded72_ham7(d);
    unsigned int p7 = (stp64_popcount64(d) ^ stp64_popcount8(ham)) & 1U;
    return (uint8_t)(ham | (uint8_t)(p7 << 7));
}

/* Returns: 0 = clean, 1 = single-bit healed in place, -1 = uncorrectable */
STP64_INLINE int stp64_secded72_heal(uint64_t* d, uint8_t* ecc_byte) {
    static const signed char STP64_SYN_TO_BIT[72] = {
        -1, -1, -1,  0, -1,  1,  2,  3, -1,  4,  5,  6,  7,  8,  9, 10,
        -1, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56,
        -1, 57, 58, 59, 60, 61, 62, 63
    };
    uint8_t ham_now = stp64_secded72_ham7(*d);
    uint8_t syndrome = (uint8_t)((ham_now ^ (*ecc_byte & 0x7FU)) & 0x7FU);
    unsigned int overall = (stp64_popcount64(*d) ^ stp64_popcount8(*ecc_byte)) & 1U;
    signed char bit_idx;

    if (syndrome == 0U && overall == 0U) {
        return 0;
    }
    if (syndrome != 0U && overall == 0U) {
        return -1;
    }
    if (syndrome == 0U && overall == 1U) {
        *ecc_byte = (uint8_t)(*ecc_byte ^ 0x80U);
        return 1;
    }
    if ((syndrome & (uint8_t)(syndrome - 1U)) == 0U && syndrome <= 64U) {
        *ecc_byte = (uint8_t)(*ecc_byte ^ syndrome);
        return 1;
    }
    if (syndrome <= 71U) {
        bit_idx = STP64_SYN_TO_BIT[syndrome];
        if (bit_idx >= 0) {
            *d ^= (1ULL << (unsigned int)bit_idx);
            return 1;
        }
    }
    return -1;
}

/* Validates printable ASCII target <= 8 bytes and uppercases 'a'..'z'. */
STP64_INLINE int stp64_normalize_target(char out_slot[8], const char* target) {
    size_t i;
    memset(out_slot, 0, 8U);
    if (!target) {
        return STP64_OK;
    }
    for (i = 0U; target[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)target[i];
        if (i >= 8U || c < 0x20U || c > 0x7EU) {
            memset(out_slot, 0, 8U);
            return STP64_ERR_TARGET;
        }
        if (c >= 'a' && c <= 'z') {
            c = (unsigned char)(c - ('a' - 'A'));
        }
        out_slot[i] = (char)c;
    }
    return STP64_OK;
}

STP64_INLINE void stp64_frame_pack(uint8_t out[STP64_HEADER_BYTES], const Stp64Frame* f) {
    memcpy(out, f->magic, 8U);
    stp64_store_le32(out + 8U, f->ver);
    stp64_store_le32(out + 12U, f->op);
    stp64_store_le32(out + 16U, f->flags);
    stp64_store_le32(out + 20U, f->len);
    stp64_store_le64(out + 24U, f->seq);
    stp64_store_le64(out + 32U, f->cap_mask);
    stp64_store_le64(out + 40U, f->fnv1a);
    stp64_store_le64(out + 48U, f->ecc);
    memcpy(out + 56U, f->target, 8U);
}

STP64_INLINE void stp64_frame_unpack(Stp64Frame* f, const uint8_t in[STP64_HEADER_BYTES]) {
    memcpy(f->magic, in, 8U);
    f->ver      = stp64_load_le32(in + 8U);
    f->op       = stp64_load_le32(in + 12U);
    f->flags    = stp64_load_le32(in + 16U);
    f->len      = stp64_load_le32(in + 20U);
    f->seq      = stp64_load_le64(in + 24U);
    f->cap_mask = stp64_load_le64(in + 32U);
    f->fnv1a    = stp64_load_le64(in + 40U);
    f->ecc      = stp64_load_le64(in + 48U);
    memcpy(f->target, in + 56U, 8U);
}

STP64_INLINE uint64_t stp64_compute_ecc_word(const uint8_t wire[STP64_HEADER_BYTES]) {
    static const unsigned int word_offsets[7] = { 0U, 8U, 16U, 24U, 32U, 40U, 56U };
    uint8_t ecc_b[8];
    uint8_t guard = (uint8_t)STP64_ECC_GUARD_XOR;
    unsigned int m;

    for (m = 0U; m < 7U; ++m) {
        uint64_t w = stp64_load_le64(wire + word_offsets[m]);
        ecc_b[m] = stp64_secded72_encode(w);
        guard = (uint8_t)(guard ^ ecc_b[m]);
    }
    ecc_b[7] = guard;
    return stp64_load_le64(ecc_b);
}

STP64_INLINE int stp64_frame_seal(
    Stp64Frame* f,
    uint32_t op,
    uint32_t flags,
    uint64_t seq,
    uint64_t cap_mask,
    const char* target,
    const void* payload,
    uint32_t len
) {
    uint8_t wire[STP64_HEADER_BYTES];
    int trc;

    if (!f) {
        return STP64_ERR_NULL;
    }
    if (op < STP64_OP_INIT || op > STP64_OP_PING) {
        return STP64_ERR_OP;
    }
    if (len > STP64_MAX_INLINE_BYTES) {
        return STP64_ERR_LEN;
    }
    if (len > 0U && !payload) {
        return STP64_ERR_NULL;
    }

    memset(f, 0, sizeof(*f));
    trc = stp64_normalize_target(f->target, target);
    if (trc != STP64_OK) {
        return trc;
    }

    memcpy(f->magic, STP64_MAGIC_STR, 8U);
    f->ver      = STP64_VERSION;
    f->op       = op;
    f->flags    = flags;
    f->len      = len;
    f->seq      = seq;
    f->cap_mask = cap_mask;
    f->fnv1a    = stp64_fnv1a64(payload, (size_t)len);

    stp64_frame_pack(wire, f);
    f->ecc = stp64_compute_ecc_word(wire);
    return STP64_OK;
}

/*
 * Raw-wire verify helper (fail-closed): validates/heals ECC on a local copy
 * BEFORE trusting magic, ver, op, len, cap_mask, or payload FNV-1a. Writes
 * *out_frame ONLY when every check succeeds.
 */
STP64_INLINE int stp64_wire_verify(
    const uint8_t wire[STP64_HEADER_BYTES],
    const void* payload,
    size_t payload_len,
    uint64_t required_caps,
    Stp64Frame* out_frame,
    int* out_healed
) {
    static const unsigned int word_offsets[7] = { 0U, 8U, 16U, 24U, 32U, 40U, 56U };
    uint8_t buf[STP64_HEADER_BYTES];
    uint8_t ecc_b[8];
    uint8_t expected_guard;
    Stp64Frame tmp;
    int healed = 0;
    int rc;
    unsigned int m;

    if (out_healed) {
        *out_healed = 0;
    }
    if (!wire) {
        return STP64_ERR_NULL;
    }

    memcpy(buf, wire, STP64_HEADER_BYTES);
    memcpy(ecc_b, buf + 48U, 8U);

    for (m = 0U; m < 7U; ++m) {
        uint64_t w = stp64_load_le64(buf + word_offsets[m]);
        rc = stp64_secded72_heal(&w, &ecc_b[m]);
        if (rc < 0) {
            return STP64_ERR_ECC_DOUBLE;
        }
        if (rc > 0) {
            healed += rc;
            stp64_store_le64(buf + word_offsets[m], w);
        }
    }

    expected_guard = (uint8_t)STP64_ECC_GUARD_XOR;
    for (m = 0U; m < 7U; ++m) {
        expected_guard = (uint8_t)(expected_guard ^ ecc_b[m]);
    }
    if (ecc_b[7] != expected_guard) {
        if (healed == 0 && stp64_popcount8((uint8_t)(ecc_b[7] ^ expected_guard)) == 1U) {
            ecc_b[7] = expected_guard;
            healed += 1;
        } else {
            return STP64_ERR_ECC_DOUBLE;
        }
    }

    memcpy(buf + 48U, ecc_b, 8U);
    stp64_frame_unpack(&tmp, buf);

    if (memcmp(tmp.magic, STP64_MAGIC_STR, 8U) != 0) {
        return STP64_ERR_MAGIC;
    }
    if (tmp.ver != STP64_VERSION) {
        return STP64_ERR_VERSION;
    }
    if (tmp.op < STP64_OP_INIT || tmp.op > STP64_OP_PING) {
        return STP64_ERR_OP;
    }
    if (tmp.len > STP64_MAX_INLINE_BYTES) {
        return STP64_ERR_LEN;
    }
    if ((tmp.cap_mask & required_caps) != required_caps) {
        return STP64_ERR_CAP_DENIED;
    }
    if (payload_len != (size_t)tmp.len) {
        return STP64_ERR_LEN;
    }
    if (tmp.len > 0U && !payload) {
        return STP64_ERR_NULL;
    }
    if (stp64_fnv1a64(payload, payload_len) != tmp.fnv1a) {
        return STP64_ERR_FNV1A;
    }

    if (out_frame) {
        *out_frame = tmp;
    }
    if (out_healed) {
        *out_healed = healed;
    }
    return (healed > 0) ? STP64_HEALED : STP64_OK;
}

STP64_INLINE int stp64_frame_verify(
    Stp64Frame* f,
    const void* payload,
    size_t payload_len,
    uint64_t required_caps,
    int* out_healed
) {
    uint8_t wire[STP64_HEADER_BYTES];
    if (!f) {
        if (out_healed) {
            *out_healed = 0;
        }
        return STP64_ERR_NULL;
    }
    stp64_frame_pack(wire, f);
    return stp64_wire_verify(wire, payload, payload_len, required_caps, f, out_healed);
}

#ifdef __cplusplus
}
#endif

#endif /* STP64_H */
