/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 crazy2266
 *
 * HMAC-SHA256 known-answer tests.
 * Vectors from RFC 4231, section 4.
 */

#include <stdio.h>
#include <string.h>
#include <sdcrypt/hmac.h>
#include <sdcrypt/config.h>
#include "test_common.h"

#if SDC_ENABLE_HMAC

typedef struct {
    const char *name;
    const uint8_t *key;
    size_t key_len;
    const uint8_t *data;
    size_t data_len;
    const char *expected_hex;
    size_t cmp_len;
} hmac_vector;

static uint8_t nibble(int c) {
    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
    if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
    return 0;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    size_t n = 0;
    while (hex[0] && hex[1] && n < out_len) {
        out[n++] = (uint8_t)((nibble(hex[0]) << 4) | nibble(hex[1]));
        hex += 2;
    }
    return hex[0] == '\0';
}

static void check_vector(const hmac_vector *v) {
    uint8_t expected[32];
    uint8_t out[32];

    memset(expected, 0, sizeof(expected));
    memset(out, 0, sizeof(out));
    if (!hex_to_bytes(v->expected_hex, expected, sizeof(expected))) {
        T_CHECK(0, "test vector hex string is malformed");
        return;
    }

    sdc_hmac_sha256(out, v->key, v->key_len, v->data, v->data_len);
    T_CHECK_MEM(out, expected, v->cmp_len, v->name);
}

int main(void) {
    static const char data6[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    static const char data7[] =
        "This is a test using a larger than block-size key and a larger than "
        "block-size data. The key needs to be hashed before being used by the "
        "HMAC algorithm.";

    uint8_t key_0b[20];
    uint8_t key_0c[20];
    uint8_t key_aa[20];
    uint8_t key_25[25];
    uint8_t key_aa_131[131];
    uint8_t data_dd[50];
    uint8_t data_cd[50];

    T_SUITE("HMAC-SHA256 Known-Answer Tests (RFC 4231)");

    memset(key_0b, 0x0b, sizeof(key_0b));
    memset(key_0c, 0x0c, sizeof(key_0c));
    memset(key_aa, 0xaa, sizeof(key_aa));
    memset(key_aa_131, 0xaa, sizeof(key_aa_131));
    memset(data_dd, 0xdd, sizeof(data_dd));
    memset(data_cd, 0xcd, sizeof(data_cd));
    for (size_t i = 0; i < sizeof(key_25); i++) {
        key_25[i] = (uint8_t)(i + 1);
    }

    const hmac_vector vectors[] = {
        {
            "case 1: 20-byte 0x0b key, \"Hi There\"",
            key_0b, sizeof(key_0b),
            (const uint8_t *)"Hi There", 8,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32
        },
        {
            "case 2: \"Jefe\" key, \"what do ya want for nothing?\"",
            (const uint8_t *)"Jefe", 4,
            (const uint8_t *)"what do ya want for nothing?", 28,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32
        },
        {
            "case 3: 20-byte 0xaa key, 50-byte 0xdd data",
            key_aa, sizeof(key_aa),
            data_dd, sizeof(data_dd),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 32
        },
        {
            "case 4: 25-byte 0x01..0x19 key, 50-byte 0xcd data",
            key_25, sizeof(key_25),
            data_cd, sizeof(data_cd),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 32
        },
        {
            "case 5: 20-byte 0x0c key, \"Test With Truncation\" (128-bit)",
            key_0c, sizeof(key_0c),
            (const uint8_t *)"Test With Truncation", 20,
            "a3b6167473100ee06e0c796c2955552b", 16
        },
        {
            "case 6: 131-byte key, block-size key message",
            key_aa_131, sizeof(key_aa_131),
            (const uint8_t *)data6, sizeof(data6) - 1,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32
        },
        {
            "case 7: 131-byte key, long message",
            key_aa_131, sizeof(key_aa_131),
            (const uint8_t *)data7, sizeof(data7) - 1,
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 32
        }
    };

    T_SECTION("one-shot API");
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        check_vector(&vectors[i]);
    }

    T_SECTION("incremental API matches one-shot API");
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        const hmac_vector *v = &vectors[i];
        uint8_t expected[32];
        uint8_t out[32];
        sdc_hmac_sha256_ctx ctx;
        size_t offset = 0;
        size_t chunk = 1;

        memset(expected, 0, sizeof(expected));
        memset(out, 0, sizeof(out));
        hex_to_bytes(v->expected_hex, expected, sizeof(expected));

        sdc_hmac_sha256_init(&ctx, v->key, v->key_len);
        while (offset < v->data_len) {
            size_t n = chunk;
            if (n > v->data_len - offset) n = v->data_len - offset;
            sdc_hmac_sha256_update(&ctx, v->data + offset, n);
            offset += n;
            chunk = chunk % 7 + 1;
        }
        sdc_hmac_sha256_final(&ctx, out);
        T_CHECK_MEM(out, expected, v->cmp_len, v->name);
    }

    T_SUMMARY();
}

#else

int main(void) {
    printf("[SKIP] HMAC disabled in config.h\n");
    return 0;
}

#endif /* SDC_ENABLE_HMAC */
