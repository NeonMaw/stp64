/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Neon Maw LLC (https://neonmaw.org) */
/* Exhaustive unit tests for include/stp64.h */

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "stp64.h"

#define FAIL(msg) do { printf("[FAIL] %s (line %d)\n", (msg), __LINE__); return 1; } while (0)

static int check_layout(void) {
    if (sizeof(Stp64Frame) != 64U) FAIL("sizeof(Stp64Frame) != 64");
    if (offsetof(Stp64Frame, magic) != 0U) FAIL("offset magic");
    if (offsetof(Stp64Frame, ver) != 8U) FAIL("offset ver");
    if (offsetof(Stp64Frame, op) != 12U) FAIL("offset op");
    if (offsetof(Stp64Frame, flags) != 16U) FAIL("offset flags");
    if (offsetof(Stp64Frame, len) != 20U) FAIL("offset len");
    if (offsetof(Stp64Frame, seq) != 24U) FAIL("offset seq");
    if (offsetof(Stp64Frame, cap_mask) != 32U) FAIL("offset cap_mask");
    if (offsetof(Stp64Frame, fnv1a) != 40U) FAIL("offset fnv1a");
    if (offsetof(Stp64Frame, ecc) != 48U) FAIL("offset ecc");
    if (offsetof(Stp64Frame, target) != 56U) FAIL("offset target");
    printf("[PASS] Layout & offsets (64B exact, 0B padding)\n");
    return 0;
}

static int check_single_bit_heals(const uint8_t clean_wire[64], const char* payload, size_t plen) {
    unsigned int byte_idx;
    unsigned int bit_idx;
    unsigned int healed_total = 0U;
    uint8_t mut[64];
    uint8_t out_wire[64];
    Stp64Frame f;
    int healed = 0;
    int rc;

    for (byte_idx = 0U; byte_idx < 64U; ++byte_idx) {
        for (bit_idx = 0U; bit_idx < 8U; ++bit_idx) {
            memcpy(mut, clean_wire, 64U);
            mut[byte_idx] = (uint8_t)(mut[byte_idx] ^ (uint8_t)(1U << bit_idx));
            stp64_frame_unpack(&f, mut);
            rc = stp64_frame_verify(&f, payload, plen, 0x01ULL, &healed);
            if (rc != STP64_HEALED || healed != 1) {
                printf("[FAIL] 1-bit heal failed at byte=%u bit=%u rc=%d healed=%d\n",
                       byte_idx, bit_idx, rc, healed);
                return 1;
            }
            stp64_frame_pack(out_wire, &f);
            if (memcmp(out_wire, clean_wire, 64U) != 0) {
                printf("[FAIL] 1-bit healed wire mismatch at byte=%u bit=%u\n", byte_idx, bit_idx);
                return 1;
            }
            healed_total += 1U;
        }
    }
    if (healed_total != 512U) FAIL("Expected 512/512 single-bit heals");
    printf("[PASS] Exhaustive 1-bit ECC heal: %u/512 bits (448 data + 56 parity + 8 guard)\n", healed_total);
    return 0;
}

static int check_double_bit_rejects(const uint8_t clean_wire[64], const char* payload, size_t plen) {
    static const unsigned int word_offsets[8] = { 0U, 8U, 16U, 24U, 32U, 40U, 48U, 56U };
    unsigned int w;
    unsigned int rejected = 0U;
    uint8_t mut[64];
    Stp64Frame f;
    int rc;

    for (w = 0U; w < 8U; ++w) {
        memcpy(mut, clean_wire, 64U);
        mut[word_offsets[w]] = (uint8_t)(mut[word_offsets[w]] ^ 0x03U);
        stp64_frame_unpack(&f, mut);
        rc = stp64_frame_verify(&f, payload, plen, 0x01ULL, NULL);
        if (rc != STP64_ERR_ECC_DOUBLE) {
            printf("[FAIL] 2-bit reject failed on word=%u rc=%d\n", w, rc);
            return 1;
        }
        rejected += 1U;
    }
    printf("[PASS] 2-bit ECC reject across all %u 64-bit header words\n", rejected);
    return 0;
}

static int check_negative_gates(const uint8_t clean_wire[64], const char* payload, size_t plen) {
    Stp64Frame f;
    char bad_payload[32];
    uint8_t wire[64];
    int rc;

    /* 1. Payload tamper caught by FNV-1a */
    memcpy(bad_payload, payload, plen);
    bad_payload[0] = (char)(bad_payload[0] ^ 0x01);
    stp64_frame_unpack(&f, clean_wire);
    rc = stp64_frame_verify(&f, bad_payload, plen, 0x01ULL, NULL);
    if (rc != STP64_ERR_FNV1A) FAIL("Payload tamper not caught");

    /* 2. Capability denial */
    stp64_frame_unpack(&f, clean_wire);
    rc = stp64_frame_verify(&f, payload, plen, 0x02ULL, NULL);
    if (rc != STP64_ERR_CAP_DENIED) FAIL("Capability denial failed");

    /* 3. Oversized length rejected at seal & verify */
    rc = stp64_frame_seal(&f, STP64_OP_CALL, 0U, 2ULL, 0x01ULL, "ECHO", payload, STP64_MAX_INLINE_BYTES + 1U);
    if (rc != STP64_ERR_LEN) FAIL("Oversized seal not rejected");

    memset(&f, 0, sizeof(f));
    memcpy(f.magic, STP64_MAGIC_STR, 8U);
    f.ver = STP64_VERSION;
    f.op = STP64_OP_CALL;
    f.len = STP64_MAX_INLINE_BYTES + 1U;
    stp64_frame_pack(wire, &f);
    f.ecc = stp64_compute_ecc_word(wire);
    rc = stp64_frame_verify(&f, NULL, 0U, 0ULL, NULL);
    if (rc != STP64_ERR_LEN) FAIL("Oversized verify not rejected");

    /* 4. Bad magic rejected even with valid ECC */
    memset(&f, 0, sizeof(f));
    memcpy(f.magic, "BADMAGIC", 8U);
    f.ver = STP64_VERSION;
    f.op = STP64_OP_PING;
    stp64_frame_pack(wire, &f);
    f.ecc = stp64_compute_ecc_word(wire);
    rc = stp64_frame_verify(&f, NULL, 0U, 0ULL, NULL);
    if (rc != STP64_ERR_MAGIC) FAIL("Bad magic not rejected");

    /* 5. Bad version rejected even with valid ECC */
    memset(&f, 0, sizeof(f));
    memcpy(f.magic, STP64_MAGIC_STR, 8U);
    f.ver = 99U;
    f.op = STP64_OP_PING;
    stp64_frame_pack(wire, &f);
    f.ecc = stp64_compute_ecc_word(wire);
    rc = stp64_frame_verify(&f, NULL, 0U, 0ULL, NULL);
    if (rc != STP64_ERR_VERSION) FAIL("Bad version not rejected");

    /* 6. Invalid opcode rejected at seal */
    rc = stp64_frame_seal(&f, 99U, 0U, 3ULL, 0ULL, "BAD", NULL, 0U);
    if (rc != STP64_ERR_OP) FAIL("Bad opcode not rejected");

    /* 7. Length mismatch rejected */
    stp64_frame_unpack(&f, clean_wire);
    rc = stp64_frame_verify(&f, payload, plen - 1U, 0x01ULL, NULL);
    if (rc != STP64_ERR_LEN) FAIL("Length mismatch not rejected");

    printf("[PASS] Negative security gates (FNV-1a, cap_mask, len, magic, ver, op)\n");
    return 0;
}

static int check_wire_verify_and_targets(const uint8_t clean_wire[64], const char* payload, size_t plen) {
    uint8_t mut[64];
    uint8_t out_wire[64];
    Stp64Frame out_f;
    Stp64Frame sentinel;
    int healed = 0;
    int rc;

    /* 1. stp64_wire_verify clean path */
    memset(&out_f, 0, sizeof(out_f));
    rc = stp64_wire_verify(clean_wire, payload, plen, 0x09ULL, &out_f, &healed);
    if (rc != STP64_OK || healed != 0) FAIL("stp64_wire_verify clean failed");

    /* 2. stp64_wire_verify single-bit heal directly from raw wire */
    memcpy(mut, clean_wire, 64U);
    mut[32] = (uint8_t)(mut[32] ^ 0x08U);
    memset(&out_f, 0, sizeof(out_f));
    rc = stp64_wire_verify(mut, payload, plen, 0x09ULL, &out_f, &healed);
    if (rc != STP64_HEALED || healed != 1) FAIL("stp64_wire_verify 1-bit heal failed");
    stp64_frame_pack(out_wire, &out_f);
    if (memcmp(out_wire, clean_wire, 64U) != 0) FAIL("stp64_wire_verify healed bytes mismatch");

    /* 3. Fail-closed: out_frame untouched on double-bit ECC fault */
    memcpy(mut, clean_wire, 64U);
    mut[24] = (uint8_t)(mut[24] ^ 0x03U);
    memset(&sentinel, 0x5A, sizeof(sentinel));
    out_f = sentinel;
    rc = stp64_wire_verify(mut, payload, plen, 0x09ULL, &out_f, &healed);
    if (rc != STP64_ERR_ECC_DOUBLE || healed != 0) FAIL("stp64_wire_verify 2-bit reject failed");
    if (memcmp(&out_f, &sentinel, sizeof(sentinel)) != 0) FAIL("out_frame mutated on error");

    /* 4. Target validation: >8 chars rejected, control byte rejected, lowercase normalized */
    rc = stp64_frame_seal(&out_f, STP64_OP_CALL, 0U, 42ULL, 0x09ULL, "TOOLONGNAME", payload, (uint32_t)plen);
    if (rc != STP64_ERR_TARGET) FAIL("Overlong target not rejected");

    rc = stp64_frame_seal(&out_f, STP64_OP_CALL, 0U, 42ULL, 0x09ULL, "BAD\x01", payload, (uint32_t)plen);
    if (rc != STP64_ERR_TARGET) FAIL("Control-char target not rejected");

    rc = stp64_frame_seal(&out_f, STP64_OP_CALL, 0U, 42ULL, 0x09ULL, "echo", payload, (uint32_t)plen);
    if (rc != STP64_OK) FAIL("Lowercase target seal failed");
    stp64_frame_pack(out_wire, &out_f);
    if (memcmp(out_wire, clean_wire, 64U) != 0) FAIL("Lowercase target did not normalize to ECHO");

    printf("[PASS] Raw wire verify (fail-closed) & strict target normalization\n");
    return 0;
}

int main(void) {
    const char* payload = "hello stp64";
    size_t plen = strlen(payload);
    Stp64Frame f;
    uint8_t wire[64];
    unsigned int i;
    int rc;

    if (check_layout() != 0) return 1;

    rc = stp64_frame_seal(&f, STP64_OP_CALL, 0U, 42ULL, 0x09ULL, "ECHO", payload, (uint32_t)plen);
    if (rc != STP64_OK) FAIL("seal failed");
    stp64_frame_pack(wire, &f);

    stp64_frame_unpack(&f, wire);
    rc = stp64_frame_verify(&f, payload, plen, 0x09ULL, NULL);
    if (rc != STP64_OK) FAIL("clean verify failed");
    printf("[PASS] Clean seal + verify round-trip\n");

    if (check_single_bit_heals(wire, payload, plen) != 0) return 1;
    if (check_double_bit_rejects(wire, payload, plen) != 0) return 1;
    if (check_negative_gates(wire, payload, plen) != 0) return 1;
    if (check_wire_verify_and_targets(wire, payload, plen) != 0) return 1;

    printf("VECTOR_HEX=");
    for (i = 0U; i < 64U; ++i) {
        printf("%02x", (unsigned int)wire[i]);
    }
    printf("\n");
    return 0;
}
