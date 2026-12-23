#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"

static void to_hex(const uint8_t in[32], char out[65]) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = hex[in[i] & 0x0fu];
    }
    out[64] = '\0';
}

static int run_case(const char* name,
                    const uint8_t* key, size_t key_len,
                    const uint8_t* msg, size_t msg_len,
                    const char* expected_hex) {
    uint8_t digest[32];
    char actual_hex[65];

    isurus_hmac_sha256(key, key_len, msg, msg_len, digest);
    to_hex(digest, actual_hex);

    if (strcmp(actual_hex, expected_hex) != 0) {
        fprintf(stderr, "FAIL %s\n  expected: %s\n  actual:   %s\n",
                name, expected_hex, actual_hex);
        return 1;
    }
    printf("PASS %s (%s)\n", name, actual_hex);
    return 0;
}

int main(void) {
    int fails = 0;

    /* RFC 4231 Test Case 1: 20-byte key 0x0b, msg "Hi There" */
    {
        uint8_t key[20];
        memset(key, 0x0b, sizeof(key));
        const char* msg = "Hi There";
        fails += run_case(
            "RFC4231-TC1",
            key, sizeof(key),
            (const uint8_t*)msg, strlen(msg),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }

    /* RFC 4231 Test Case 2: key "Jefe", msg "what do ya want for nothing?" */
    {
        const char* key = "Jefe";
        const char* msg = "what do ya want for nothing?";
        fails += run_case(
            "RFC4231-TC2",
            (const uint8_t*)key, strlen(key),
            (const uint8_t*)msg, strlen(msg),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    /* RFC 4231 Test Case 3: 20-byte key 0xaa, 50-byte msg 0xdd */
    {
        uint8_t key[20];
        uint8_t msg[50];
        memset(key, 0xaa, sizeof(key));
        memset(msg, 0xdd, sizeof(msg));
        fails += run_case(
            "RFC4231-TC3",
            key, sizeof(key),
            msg, sizeof(msg),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    }

    /* RFC 4231 Test Case 4: 25-byte key 0x01..0x19, 50-byte msg 0xcd */
    {
        uint8_t key[25];
        uint8_t msg[50];
        for (size_t i = 0; i < sizeof(key); i++) {
            key[i] = (uint8_t)(i + 1u);
        }
        memset(msg, 0xcd, sizeof(msg));
        fails += run_case(
            "RFC4231-TC4",
            key, sizeof(key),
            msg, sizeof(msg),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    }

    /* RFC 4231 Test Case 6: 131-byte key 0xaa (> 64 bytes), 54-byte msg */
    {
        uint8_t key[131];
        memset(key, 0xaa, sizeof(key));
        const char* msg = "Test Using Larger Than Block-Size Key - Hash Key First";
        fails += run_case(
            "RFC4231-TC6",
            key, sizeof(key),
            (const uint8_t*)msg, strlen(msg),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    if (fails != 0) {
        fprintf(stderr, "FAILED %d test(s)\n", fails);
        return 1;
    }
    printf("ALL 5 RFC 4231 TEST CASES PASSED\n");
    return 0;
}
