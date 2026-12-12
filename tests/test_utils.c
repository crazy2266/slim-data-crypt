/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 crazy2266
 *
 * Tests for the helper utilities: secure zeroing, constant-time comparison,
 * aligned allocation and endian load/store helpers.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sdcrypt/mem.h>
#include <sdcrypt/platform.h>
#include <sdcrypt/utils.h>
#include "test_common.h"

static void test_secure_memzero(void) {
    uint8_t buf[16];

    T_SECTION("sdc_secure_memzero");

    memset(buf, 0xa5, sizeof(buf));
    sdc_secure_memzero(buf, 8);
    T_CHECK(buf[0] == 0 && buf[7] == 0, "zeroes the requested prefix");
    T_CHECK(buf[8] == 0xa5 && buf[15] == 0xa5, "leaves the rest of the buffer alone");

    sdc_secure_memzero(buf, sizeof(buf));
    int all_zero = 1;
    for (size_t i = 0; i < sizeof(buf); i++) {
        if (buf[i] != 0) all_zero = 0;
    }
    T_CHECK(all_zero, "zeroes the whole buffer");

    sdc_secure_memzero(buf, 0);
    sdc_secure_memzero(NULL, 0);
    T_CHECK(1, "accepts a zero length (and a NULL pointer)");
}

static void test_secure_memcmp(void) {
    uint8_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t b[8];

    T_SECTION("sdc_secure_memcmp");

    memcpy(b, a, sizeof(b));
    T_CHECK(sdc_secure_memcmp(a, b, sizeof(a)) == 0, "equal buffers compare equal");
    T_CHECK(sdc_secure_memcmp(a, b, 0) == 0, "zero length compares equal");

    b[0] ^= 0x01;
    T_CHECK(sdc_secure_memcmp(a, b, sizeof(a)) != 0, "difference in first byte detected");

    memcpy(b, a, sizeof(b));
    b[4] ^= 0x80;
    T_CHECK(sdc_secure_memcmp(a, b, sizeof(a)) != 0, "difference in middle byte detected");

    memcpy(b, a, sizeof(b));
    b[7] ^= 0xff;
    T_CHECK(sdc_secure_memcmp(a, b, sizeof(a)) != 0, "difference in last byte detected");

    memcpy(b, a, sizeof(b));
    b[7] ^= 0xff;
    T_CHECK(sdc_secure_memcmp(a, b, 7) == 0, "bytes past the requested length are ignored");
}

static void test_aligned_alloc(void) {
    static const size_t alignments[] = {1, 2, 4, 8, 16, 32, 64, 128};
    const size_t size = 37;

    T_SECTION("sdc_aligned_alloc");

    for (size_t i = 0; i < sizeof(alignments) / sizeof(alignments[0]); i++) {
        size_t alignment = alignments[i];
        uint8_t *p = (uint8_t *)sdc_aligned_alloc(alignment, size);
        char desc[64];

        snprintf(desc, sizeof(desc), "alignment %u returns an aligned pointer",
                 (unsigned)alignment);
        T_CHECK(p != NULL && ((uintptr_t)p % alignment) == 0, desc);

        if (p) {
            memset(p, 0x5a, size);
            T_CHECK(p[0] == 0x5a && p[size - 1] == 0x5a, "allocated block is writable");
            sdc_aligned_free(p);
        }
    }

    T_CHECK(sdc_aligned_alloc(16, 0) == NULL, "size 0 is rejected");
    T_CHECK(sdc_aligned_alloc(0, 16) == NULL, "alignment 0 is rejected");
    T_CHECK(sdc_aligned_alloc(3, 16) == NULL, "non power-of-two alignment is rejected");
    T_CHECK(sdc_aligned_alloc(6, 16) == NULL, "non power-of-two alignment 6 is rejected");
    T_CHECK(sdc_aligned_alloc(16, SIZE_MAX - 4) == NULL, "size overflow is rejected");
    T_CHECK(sdc_aligned_alloc(SIZE_MAX, 16) == NULL, "huge alignment is rejected");

    uint8_t *p1 = (uint8_t *)sdc_aligned_alloc(64, 64);
    uint8_t *p2 = (uint8_t *)sdc_aligned_alloc(64, 64);
    T_CHECK(p1 != NULL && p2 != NULL && p1 != p2 &&
            (uintptr_t)p1 + 64 <= (uintptr_t)p2,
            "concurrent allocations do not overlap");
    sdc_aligned_free(p1);
    sdc_aligned_free(p2);

    sdc_aligned_free(NULL);
    T_CHECK(1, "freeing NULL is a no-op");
}

static void test_endian(void) {
    uint8_t buf[8];

    T_SECTION("little-endian load/store");

    store32_le(buf, 0x01020304u);
    T_CHECK(buf[0] == 0x04 && buf[1] == 0x03 && buf[2] == 0x02 && buf[3] == 0x01,
            "store32_le writes least significant byte first");
    T_CHECK(load32_le(buf) == 0x01020304u, "load32_le round-trips");

    store64_le(buf, 0x0102030405060708ULL);
    T_CHECK(buf[0] == 0x08 && buf[7] == 0x01, "store64_le writes least significant byte first");
    T_CHECK(load64_le(buf) == 0x0102030405060708ULL, "load64_le round-trips");

    T_SECTION("big-endian load/store");

    store32_be(buf, 0x01020304u);
    T_CHECK(buf[0] == 0x01 && buf[1] == 0x02 && buf[2] == 0x03 && buf[3] == 0x04,
            "store32_be writes most significant byte first");
    T_CHECK(load32_be(buf) == 0x01020304u, "load32_be round-trips");

    store64_be(buf, 0x0102030405060708ULL);
    T_CHECK(buf[0] == 0x01 && buf[7] == 0x08, "store64_be writes most significant byte first");
    T_CHECK(load64_be(buf) == 0x0102030405060708ULL, "load64_be round-trips");

    T_SECTION("word width load/store");

    {
        sdc_word_t value = (sdc_word_t)1 << (SDC_WORD_BITS - 1);
        value |= 0x5a;
        store_word_le(buf, value);
        T_CHECK(load_word_le(buf) == value, "store_word_le/load_word_le round-trips");
        T_CHECK(buf[SDC_WORD_SIZE - 1] == 0x80, "store_word_le puts the top bit last");
        store_word_be(buf, value);
        T_CHECK(load_word_be(buf) == value, "store_word_be/load_word_be round-trips");
        T_CHECK(buf[0] == 0x80, "store_word_be puts the top bit first");
    }
}

int main(void) {
    T_SUITE("Utility Functions");

    test_secure_memzero();
    test_secure_memcmp();
    test_aligned_alloc();
    test_endian();

    T_SUMMARY();
}
