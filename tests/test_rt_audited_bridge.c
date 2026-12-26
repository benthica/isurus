/* Strict ISO C99 ASan+UBSan test suite for runtime/isurus_rt.h include guard
 * and ISURUS_USE_AUDITED_CRYPTO Monocypher 4.0.2 delegation bridge.
 *
 * Build & run (default single-header mode, double-include guarded):
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -I runtime tests/test_rt_audited_bridge.c -o /tmp/test_rt_bridge_default
 *   /tmp/test_rt_bridge_default
 *
 * Build & run (audited Monocypher mode):
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -DISURUS_USE_AUDITED_CRYPTO -I runtime \
 *      tests/test_rt_audited_bridge.c runtime/vendor/monocypher.c \
 *      -o /tmp/test_rt_bridge_audited
 *   /tmp/test_rt_bridge_audited
 */

#include "isurus_rt.h"
#include "isurus_rt.h" /* Intentional double include: guards lines 5707+ */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static void bytes_to_hex_buf(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2U]      = hex[(in[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[in[i] & 0x0fU];
    }
    out[len * 2U] = '\0';
}

static void test_double_include_and_post_5706_symbol(void) {
    /* Verify a symbol from the DATA_V24 section (originally past premature #endif) */
    int64_t val = 0;
    CHECK(isurus_raw_json_parse_i64("42", &val) == 1 && val == 42,
          "isurus_raw_json_parse_i64 works after double include");
}

static void test_blake2b_256(void) {
    uint8_t digest[32];
    char hex[65];

    /* 1. RFC 7693 / known BLAKE2b-256("") */
    isurus_blake2b_256(digest, (const uint8_t *)"", 0U, NULL, 0U);
    bytes_to_hex_buf(digest, 32U, hex);
    printf("BLAKE2B_EMPTY=%s\n", hex);
    CHECK(strcmp(hex,
                 "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8") == 0,
          "BLAKE2b-256 empty message matches RFC 7693");

    /* 2. BLAKE2b-256("abc") */
    isurus_blake2b_256(digest, (const uint8_t *)"abc", 3U, NULL, 0U);
    bytes_to_hex_buf(digest, 32U, hex);
    printf("BLAKE2B_ABC=%s\n", hex);
    CHECK(strcmp(hex,
                 "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319") == 0,
          "BLAKE2b-256 'abc' matches expected digest");

    /* 3. Multi-block unkeyed (>128 bytes) */
    uint8_t long_msg[200];
    for (size_t i = 0; i < sizeof(long_msg); i++) {
        long_msg[i] = (uint8_t)(i & 0xffU);
    }
    isurus_blake2b_256(digest, long_msg, sizeof(long_msg), NULL, 0U);
    bytes_to_hex_buf(digest, 32U, hex);
    printf("BLAKE2B_200=%s\n", hex);

    /* 4. Keyed BLAKE2b-256 */
    uint8_t key[32];
    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)(0x40U + i);
    }
    isurus_blake2b_256(digest, (const uint8_t *)"isurus-wave2-bridge", 19U, key, sizeof(key));
    bytes_to_hex_buf(digest, 32U, hex);
    printf("BLAKE2B_KEYED=%s\n", hex);

    /* 5. Keyed BLAKE2b-256 with >64 byte key (clamped to 64 bytes) */
    uint8_t long_key[80];
    for (size_t i = 0; i < sizeof(long_key); i++) {
        long_key[i] = (uint8_t)(i + 1U);
    }
    uint8_t digest_clamped[32];
    isurus_blake2b_256(digest, (const uint8_t *)"msg", 3U, long_key, sizeof(long_key));
    isurus_blake2b_256(digest_clamped, (const uint8_t *)"msg", 3U, long_key, 64U);
    CHECK(memcmp(digest, digest_clamped, 32U) == 0,
          "BLAKE2b-256 >64-byte key clamps identically to 64 bytes");
}

static void test_aead_roundtrip_and_tamper(void) {
    uint8_t key[32];
    uint8_t nonce[24];
    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)(i * 3U + 7U);
    }
    for (size_t i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)(i * 5U + 11U);
    }

    const char *cases[] = {
        "",
        "hello",
        "isurus audited Monocypher 4.0.2 XChaCha20-Poly1305 bridge test payload exceeding 64 bytes!"
    };
    const char *labels[] = { "EMPTY", "HELLO", "LONG" };

    for (size_t c = 0; c < 3U; c++) {
        char *ct_hex = (char *)isurus_crypto_aead_encrypt_raw(key, nonce, cases[c]);
        CHECK(ct_hex != NULL, "encrypt returns non-null hex");
        if (!ct_hex) continue;
        printf("AEAD_%s=%s\n", labels[c], ct_hex);

        size_t expected_hex_len = (strlen(cases[c]) + 16U) * 2U;
        CHECK(strlen(ct_hex) == expected_hex_len, "ciphertext+tag hex length matches");

        char *pt = isurus_crypto_aead_decrypt_raw(key, nonce, ct_hex);
        CHECK(pt != NULL && strcmp(pt, cases[c]) == 0, "decrypt round-trip matches plaintext");
        free(pt);

        /* Tamper 1: flip a ciphertext byte (if non-empty) or tag byte */
        char *tampered = (char *)malloc(strlen(ct_hex) + 1U);
        CHECK(tampered != NULL, "malloc tampered copy");
        if (tampered) {
            strcpy(tampered, ct_hex);
            tampered[0] = (tampered[0] == '0') ? '1' : '0';
            CHECK(isurus_crypto_aead_decrypt_raw(key, nonce, tampered) == NULL,
                  "flipped first nibble rejected");

            strcpy(tampered, ct_hex);
            size_t last = strlen(tampered) - 1U;
            tampered[last] = (tampered[last] == 'a') ? 'b' : 'a';
            CHECK(isurus_crypto_aead_decrypt_raw(key, nonce, tampered) == NULL,
                  "flipped tag nibble rejected");
            free(tampered);
        }

        /* Tamper 2: wrong key */
        uint8_t bad_key[32];
        memcpy(bad_key, key, sizeof(bad_key));
        bad_key[15] ^= 0x01U;
        CHECK(isurus_crypto_aead_decrypt_raw(bad_key, nonce, ct_hex) == NULL,
              "wrong key rejected");

        /* Tamper 3: wrong nonce */
        uint8_t bad_nonce[24];
        memcpy(bad_nonce, nonce, sizeof(bad_nonce));
        bad_nonce[23] ^= 0x80U;
        CHECK(isurus_crypto_aead_decrypt_raw(key, bad_nonce, ct_hex) == NULL,
              "wrong nonce rejected");

        free(ct_hex);
    }

    /* Invalid / truncated inputs */
    CHECK(isurus_crypto_aead_decrypt_raw(key, nonce, "") == NULL, "empty hex rejected");
    CHECK(isurus_crypto_aead_decrypt_raw(key, nonce, "deadbeef") == NULL, "truncated hex rejected");
    CHECK(isurus_crypto_aead_decrypt_raw(key, nonce, "zz") == NULL, "non-hex rejected");
    CHECK(isurus_crypto_aead_decrypt_raw(key, nonce, "012") == NULL, "odd-length hex rejected");
}

int main(void) {
#ifdef ISURUS_USE_AUDITED_CRYPTO
    const char *mode = "AUDITED_MONOCYPHER";
#else
    const char *mode = "DEFAULT_LEGACY";
#endif
    test_double_include_and_post_5706_symbol();
    test_blake2b_256();
    test_aead_roundtrip_and_tamper();

    if (g_failures > 0) {
        fprintf(stderr, "FAILED (%s): %d failure(s)\n", mode, g_failures);
        return 1;
    }
    printf("PASS (%s): all checks passed\n", mode);
    return 0;
}
