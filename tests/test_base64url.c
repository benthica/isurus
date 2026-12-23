#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "isurus_rt.h"

static void check_rfc4648_vector(const char* plain, const char* expected_b64url) {
    size_t plen = strlen(plain);
    size_t elen = strlen(expected_b64url);
    char enc[128];
    memset(enc, 'X', sizeof(enc));

    size_t got_enc_len = isurus_base64url_encode(
        (const uint8_t*)plain, plen, enc, sizeof(enc));
    assert(got_enc_len == elen);
    assert(enc[elen] == '\0');
    assert(strcmp(enc, expected_b64url) == 0);

    /* Exact capacity (without trailing NUL) must succeed without overflow. */
    char enc_exact[64];
    if (elen > 0) {
        assert(isurus_base64url_encode(
                   (const uint8_t*)plain, plen, enc_exact, elen) == elen);
        assert(memcmp(enc_exact, expected_b64url, elen) == 0);
        assert(isurus_base64url_encode(
                   (const uint8_t*)plain, plen, enc_exact, elen - 1U) == (size_t)-1);
    }

    uint8_t dec[128];
    size_t dec_len = 999U;
    assert(isurus_base64url_decode(
               expected_b64url, elen, dec, sizeof(dec), &dec_len) == 0);
    assert(dec_len == plen);
    if (plen > 0) {
        assert(memcmp(dec, plain, plen) == 0);
    }
}

static void check_decode_fails(const char* input) {
    uint8_t out[128];
    size_t out_len = 123U;
    int rc = isurus_base64url_decode(input, strlen(input), out, sizeof(out), &out_len);
    assert(rc == -1);
    assert(out_len == 0U);
}

int main(void) {
    /* RFC 4648 Section 10 test vectors (unpadded base64url). */
    check_rfc4648_vector("", "");
    check_rfc4648_vector("f", "Zg");
    check_rfc4648_vector("fo", "Zm8");
    check_rfc4648_vector("foo", "Zm9v");
    check_rfc4648_vector("foob", "Zm9vYg");
    check_rfc4648_vector("fooba", "Zm9vYmE");
    check_rfc4648_vector("foobar", "Zm9vYmFy");

    /* Binary bytes producing '-' (62) and '_' (63) instead of '+' and '/'. */
    {
        const uint8_t bin[] = {0xfbU, 0xefU, 0xbeU, 0xffU, 0xffU, 0xffU};
        char enc[32];
        size_t enc_len = isurus_base64url_encode(bin, sizeof(bin), enc, sizeof(enc));
        assert(enc_len == 8U);
        assert(strcmp(enc, "----____") == 0);

        uint8_t dec[16];
        size_t dec_len = 0U;
        assert(isurus_base64url_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == 0);
        assert(dec_len == sizeof(bin));
        assert(memcmp(dec, bin, sizeof(bin)) == 0);
    }
    {
        const uint8_t bin2[] = {0xfbU, 0xffU};
        char enc[16];
        size_t enc_len = isurus_base64url_encode(bin2, sizeof(bin2), enc, sizeof(enc));
        assert(enc_len == 3U);
        assert(strcmp(enc, "-_8") == 0);

        uint8_t dec[8];
        size_t dec_len = 0U;
        assert(isurus_base64url_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == 0);
        assert(dec_len == sizeof(bin2));
        assert(memcmp(dec, bin2, sizeof(bin2)) == 0);
    }

    /* Full 0..255 byte round-trip. */
    {
        uint8_t all[256];
        for (size_t i = 0; i < sizeof(all); i++) all[i] = (uint8_t)i;
        char enc[512];
        size_t enc_len = isurus_base64url_encode(all, sizeof(all), enc, sizeof(enc));
        assert(enc_len == 342U);
        assert(strchr(enc, '+') == NULL);
        assert(strchr(enc, '/') == NULL);
        assert(strchr(enc, '=') == NULL);

        uint8_t dec[256];
        size_t dec_len = 0U;
        assert(isurus_base64url_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == 0);
        assert(dec_len == sizeof(all));
        assert(memcmp(dec, all, sizeof(all)) == 0);
    }

    /* Reject padding '=', standard alphabet '+'/'/', and whitespace. */
    check_decode_fails("Zg==");
    check_decode_fails("Zm8=");
    check_decode_fails("=");
    check_decode_fails("ab+d");
    check_decode_fails("ab/d");
    check_decode_fails(" Zm9v");
    check_decode_fails("Zm9v ");
    check_decode_fails("Zm\t9v");
    check_decode_fails("Zm\r9v");
    check_decode_fails("Zm\n9v");
    check_decode_fails("Zm9v\n");

    /* Reject invalid length (len % 4 == 1). */
    check_decode_fails("A");
    check_decode_fails("AAAAA");
    check_decode_fails("Zm9vA");

    /* Reject non-canonical trailing padding bits (rem == 2: low 4 bits must be 0). */
    check_decode_fails("Zh");
    check_decode_fails("Zp");
    check_decode_fails("Z_");
    {
        const char alpha[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for (int idx = 0; idx < 64; idx++) {
            char s[3] = {'Z', alpha[idx], '\0'};
            uint8_t out[4];
            size_t out_len = 0U;
            int rc = isurus_base64url_decode(s, 2U, out, sizeof(out), &out_len);
            if ((idx & 0x0f) == 0) {
                assert(rc == 0 && out_len == 1U);
            } else {
                assert(rc == -1 && out_len == 0U);
            }
        }
        /* Reject non-canonical trailing padding bits (rem == 3: low 2 bits must be 0). */
        for (int idx = 0; idx < 64; idx++) {
            char s[4] = {'Z', 'm', alpha[idx], '\0'};
            uint8_t out[4];
            size_t out_len = 0U;
            int rc = isurus_base64url_decode(s, 3U, out, sizeof(out), &out_len);
            if ((idx & 0x03) == 0) {
                assert(rc == 0 && out_len == 2U);
            } else {
                assert(rc == -1 && out_len == 0U);
            }
        }
    }

    /* Decode buffer too small and NULL pointer checks. */
    {
        uint8_t tiny[2];
        size_t out_len = 77U;
        assert(isurus_base64url_decode("Zm9v", 4U, tiny, sizeof(tiny), &out_len) == -1);
        assert(out_len == 0U);
        assert(isurus_base64url_decode("Zm9v", 4U, NULL, 4U, &out_len) == -1);
        assert(isurus_base64url_decode("Zm9v", 4U, tiny, 2U, NULL) == -1);
        assert(isurus_base64url_decode("", 0U, NULL, 0U, &out_len) == 0);
        assert(out_len == 0U);
        assert(isurus_base64url_encode(NULL, 1U, (char*)tiny, sizeof(tiny)) == (size_t)-1);
        assert(isurus_base64url_encode((const uint8_t*)"f", 1U, NULL, 4U) == (size_t)-1);
    }

    printf("ALL base64url tests passed\n");
    return 0;
}
