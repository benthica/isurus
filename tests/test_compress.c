#include "isurus_rt.h"
#include "isurus_compress.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t test_xorshift32(uint32_t* state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void fill_prng(uint8_t* buf, size_t len, uint32_t seed) {
    uint32_t s = seed;
    size_t i;
    for (i = 0; i < len; i++) {
        buf[i] = (uint8_t)(test_xorshift32(&s) & 0xFFU);
    }
}

static void test_crc32(void) {
    const uint8_t* vec = (const uint8_t*)"123456789";
    uint32_t crc;

    assert(isurus_cmp_crc32((const uint8_t*)"", 0) == 0x00000000U);
    crc = isurus_cmp_crc32(vec, 9);
    assert(crc == 0xCBF43926U);

    /* Incremental update must match one-shot. */
    crc = 0U;
    crc = isurus_cmp_crc32_update(crc, vec, 4);
    crc = isurus_cmp_crc32_update(crc, vec + 4, 5);
    assert(crc == 0xCBF43926U);

    printf("PASS test_crc32 (vec=0x%08X)\n", crc);
}

static void test_lz4_roundtrip(void) {
    static const size_t small_lens[] = { 1, 3, 5, 12, 13, 16, 32, 100 };
    uint8_t small_buf[128];
    uint8_t comp[8192];
    uint8_t decomp[8192];
    size_t clen = 0, dlen = 0;
    size_t i;
    uint8_t rep[4096];
    uint8_t rle[2000];
    uint8_t prng[2048];
    const uint8_t manual_rle[] = {
        0x15, 'A', 0x01, 0x00, 0x00
    }; /* 1 literal 'A', offset=1, match_len=5+4=9 -> 10 'A's, then 0 trailing literals */
    const uint8_t manual_rle2[] = {
        0x26, 'A', 'B', 0x02, 0x00, 0x00
    }; /* 2 literals "AB", offset=2, match_len=6+4=10 -> "ABABABABABAB", then 0 trailing literals */

    /* Empty payload */
    assert(isurus_cmp_lz4_compress(NULL, 0, comp, sizeof(comp), &clen) == ISURUS_CMP_OK);
    assert(clen == 0);
    assert(isurus_cmp_lz4_decompress(comp, 0, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
    assert(dlen == 0);

    /* Small payloads */
    fill_prng(small_buf, sizeof(small_buf), 0x12345678U);
    for (i = 0; i < sizeof(small_lens) / sizeof(small_lens[0]); i++) {
        size_t n = small_lens[i];
        assert(isurus_cmp_lz4_compress(small_buf, n, comp, sizeof(comp), &clen) == ISURUS_CMP_OK);
        assert(isurus_cmp_lz4_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
        assert(dlen == n);
        assert(memcmp(small_buf, decomp, n) == 0);
    }

    /* Repetitive payload: verify high compression ratio */
    {
        size_t rep_clen = 0, rle_clen = 0;
        for (i = 0; i < sizeof(rep); i++) {
            rep[i] = (uint8_t)("isurus-streaming-lz4-test-block-"[i & 31U]);
        }
        assert(isurus_cmp_lz4_compress(rep, sizeof(rep), comp, sizeof(comp), &rep_clen) == ISURUS_CMP_OK);
        assert(rep_clen < sizeof(rep) / 10U);
        assert(isurus_cmp_lz4_decompress(comp, rep_clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
        assert(dlen == sizeof(rep));
        assert(memcmp(rep, decomp, sizeof(rep)) == 0);

        /* Overlapping RLE match payload */
        memset(rle, 'X', sizeof(rle));
        assert(isurus_cmp_lz4_compress(rle, sizeof(rle), comp, sizeof(comp), &rle_clen) == ISURUS_CMP_OK);
        assert(rle_clen < 64U);
        assert(isurus_cmp_lz4_decompress(comp, rle_clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
        assert(dlen == sizeof(rle));
        assert(memcmp(rle, decomp, sizeof(rle)) == 0);

        /* Manual overlapping RLE decode */
        assert(isurus_cmp_lz4_decompress(manual_rle, sizeof(manual_rle), decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
        assert(dlen == 10U);
        assert(memcmp(decomp, "AAAAAAAAAA", 10) == 0);

        assert(isurus_cmp_lz4_decompress(manual_rle2, sizeof(manual_rle2), decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
        assert(dlen == 12U);
        assert(memcmp(decomp, "ABABABABABAB", 12) == 0);

        /* Pseudo-random incompressible payload */
        fill_prng(prng, sizeof(prng), 0xDEADBEEFU);
        assert(isurus_cmp_lz4_compress(prng, sizeof(prng), comp, sizeof(comp), &clen) == ISURUS_CMP_OK);
        assert(clen <= isurus_cmp_lz4_compress_bound(sizeof(prng)));
        assert(isurus_cmp_lz4_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
        assert(dlen == sizeof(prng));
        assert(memcmp(prng, decomp, sizeof(prng)) == 0);

        printf("PASS test_lz4_roundtrip (rep %zu->%zu, rle %zu->%zu, prng %zu->%zu)\n",
               sizeof(rep), rep_clen, sizeof(rle), rle_clen, sizeof(prng), clen);
    }
}

static void test_lz4_malformed(void) {
    uint8_t dst[64];
    size_t dlen = 0;
    /* Offset == 0 */
    const uint8_t bad_off0[] = { 0x10, 'A', 0x00, 0x00 };
    /* Offset > current output position */
    const uint8_t bad_off_oob[] = { 0x10, 'A', 0x02, 0x00 };
    /* Truncated literal length extension */
    const uint8_t trunc_litlen[] = { 0xF0 };
    /* Truncated literals */
    const uint8_t trunc_lits[] = { 0x50, 'A', 'B' };
    /* Truncated offset (1 byte left) */
    const uint8_t trunc_off[] = { 0x10, 'A', 0x01 };
    /* Truncated match length extension */
    const uint8_t trunc_mlen[] = { 0x1F, 'A', 0x01, 0x00 };
    /* Zip-bomb / output buffer overflow */
    const uint8_t bomb[] = { 0x1F, 'A', 0x01, 0x00, 0xFF, 0x00 };

    assert(isurus_cmp_lz4_decompress(bad_off0, sizeof(bad_off0), dst, sizeof(dst), &dlen) == ISURUS_CMP_ERR_CORRUPT);
    assert(isurus_cmp_lz4_decompress(bad_off_oob, sizeof(bad_off_oob), dst, sizeof(dst), &dlen) == ISURUS_CMP_ERR_CORRUPT);
    assert(isurus_cmp_lz4_decompress(trunc_litlen, sizeof(trunc_litlen), dst, sizeof(dst), &dlen) == ISURUS_CMP_ERR_TRUNCATED);
    assert(isurus_cmp_lz4_decompress(trunc_lits, sizeof(trunc_lits), dst, sizeof(dst), &dlen) == ISURUS_CMP_ERR_TRUNCATED);
    assert(isurus_cmp_lz4_decompress(trunc_off, sizeof(trunc_off), dst, sizeof(dst), &dlen) == ISURUS_CMP_ERR_TRUNCATED);
    assert(isurus_cmp_lz4_decompress(trunc_mlen, sizeof(trunc_mlen), dst, sizeof(dst), &dlen) == ISURUS_CMP_ERR_TRUNCATED);
    assert(isurus_cmp_lz4_decompress(bomb, sizeof(bomb), dst, 16, &dlen) == ISURUS_CMP_ERR_OVERFLOW);

    printf("PASS test_lz4_malformed\n");
}

static void test_gzip_deflate_roundtrip(void) {
    uint8_t rep[4096];
    uint8_t prng[2048];
    uint8_t comp[8192];
    uint8_t decomp[8192];
    size_t clen = 0, dlen = 0;
    size_t i;

    /* Empty payload */
    assert(isurus_cmp_gzip_compress(NULL, 0, comp, sizeof(comp), &clen) == ISURUS_CMP_OK);
    assert(clen >= 18U);
    assert(comp[0] == 0x1FU && comp[1] == 0x8BU && comp[2] == 0x08U);
    assert(isurus_cmp_gzip_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
    assert(dlen == 0);

    /* Small payload */
    {
        const uint8_t msg[] = "Hello, Isurus streaming gzip/deflate codec!";
        assert(isurus_cmp_gzip_compress(msg, sizeof(msg) - 1, comp, sizeof(comp), &clen) == ISURUS_CMP_OK);
        assert(isurus_cmp_gzip_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
        assert(dlen == sizeof(msg) - 1);
        assert(memcmp(msg, decomp, dlen) == 0);
    }

    /* Repetitive payload (fixed Huffman LZ77) */
    for (i = 0; i < sizeof(rep); i++) {
        rep[i] = (uint8_t)("RFC1951-RFC1952-gzip-deflate-ok!"[i & 31U]);
    }
    assert(isurus_cmp_gzip_compress(rep, sizeof(rep), comp, sizeof(comp), &clen) == ISURUS_CMP_OK);
    assert(comp[0] == 0x1FU && comp[1] == 0x8BU && comp[2] == 0x08U);
    assert(clen < sizeof(rep) / 10U);
    assert(isurus_cmp_gzip_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
    assert(dlen == sizeof(rep));
    assert(memcmp(rep, decomp, sizeof(rep)) == 0);

    /* Pseudo-random incompressible payload (stored block fallback) */
    fill_prng(prng, sizeof(prng), 0xCAFEBABEU);
    assert(isurus_cmp_gzip_compress(prng, sizeof(prng), comp, sizeof(comp), &clen) == ISURUS_CMP_OK);
    assert(clen <= isurus_cmp_gzip_compress_bound(sizeof(prng)));
    assert(isurus_cmp_gzip_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_OK);
    assert(dlen == sizeof(prng));
    assert(memcmp(prng, decomp, sizeof(prng)) == 0);

    /* Corrupted CRC32 rejection */
    comp[clen - 8U] ^= 0xFFU;
    assert(isurus_cmp_gzip_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_ERR_CRC);
    comp[clen - 8U] ^= 0xFFU;

    /* Corrupted ISIZE rejection */
    comp[clen - 4U] ^= 0x01U;
    assert(isurus_cmp_gzip_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_ERR_ISIZE);
    comp[clen - 4U] ^= 0x01U;

    /* Bad header rejection */
    comp[0] = 0x00U;
    assert(isurus_cmp_gzip_decompress(comp, clen, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_ERR_HEADER);
    comp[0] = 0x1FU;

    /* Truncated stream rejection */
    assert(isurus_cmp_gzip_decompress(comp, clen - 1U, decomp, sizeof(decomp), &dlen) == ISURUS_CMP_ERR_TRUNCATED);

    /* Output overflow rejection */
    assert(isurus_cmp_gzip_decompress(comp, clen, decomp, 16U, &dlen) == ISURUS_CMP_ERR_OVERFLOW);

    /* Reserved Deflate BTYPE=11 rejection */
    {
        const uint8_t bad_btype[] = { 0x07U, 0x00U }; /* BFINAL=1, BTYPE=11 */
        assert(isurus_cmp_deflate_decompress(bad_btype, sizeof(bad_btype), decomp, sizeof(decomp), &dlen) == ISURUS_CMP_ERR_CORRUPT);
    }

    printf("PASS test_gzip_deflate_roundtrip (gz_prng=%zu)\n", clen);
}

static void test_gzip_dynamic_huffman_and_multiblock(void) {
    /* Generated by Python gzip.compress(..., compresslevel=9) -> BTYPE=2 dynamic Huffman. */
    static const uint8_t dyn_gz[] = {
        0x1F, 0x8B, 0x08, 0x00, 0x25, 0x80, 0x2F, 0x6B, 0x02, 0xFF, 0xED, 0xCB,
        0xB9, 0x11, 0x80, 0x20, 0x14, 0x45, 0xD1, 0x56, 0xBE, 0x1D, 0xB8, 0x2F,
        0xA1, 0x82, 0x85, 0x7C, 0x05, 0x46, 0x66, 0x14, 0x1D, 0x81, 0xC0, 0xEE,
        0xD5, 0xD8, 0x06, 0x0C, 0xDE, 0xCD, 0x6E, 0x70, 0xAC, 0x8F, 0x67, 0xF4,
        0xA4, 0x2E, 0xC7, 0x9B, 0x9D, 0x69, 0x89, 0xC6, 0x6C, 0xEC, 0xC8, 0xBA,
        0xA0, 0xCF, 0xFD, 0xA0, 0xA0, 0x7D, 0xA0, 0x83, 0xAF, 0x75, 0x67, 0x95,
        0x50, 0xFF, 0x36, 0x3C, 0x09, 0x21, 0xA4, 0x1C, 0x2D, 0x2C, 0x2C, 0x2C,
        0x2C, 0x2C, 0x2C, 0x2C, 0x2C, 0xEC, 0xC7, 0xA6, 0x59, 0x5E, 0x94, 0x55,
        0xDD, 0xB4, 0x1D, 0x4F, 0xB3, 0xD2, 0xE6, 0x6F, 0x7F, 0x03, 0x18, 0x51,
        0xB7, 0x3E, 0x00, 0x0A, 0x00, 0x00
    };
    uint8_t expected[2560];
    uint8_t out[2560];
    size_t dlen = 0;
    size_t pos = 0;
    size_t i;

    const char* part1 = "isurus dynamic huffman interop test payload! AAAAABBBBCCCDDE";
    const char* part2 = "0123456789abcdef";
    for (i = 0; i < 40; i++) {
        memcpy(expected + pos, part1, 60);
        pos += 60;
    }
    for (i = 0; i < 10; i++) {
        memcpy(expected + pos, part2, 16);
        pos += 16;
    }
    assert(pos == 2560U);

    assert(isurus_cmp_gzip_decompress(dyn_gz, sizeof(dyn_gz), out, sizeof(out), &dlen) == ISURUS_CMP_OK);
    assert(dlen == sizeof(expected));
    assert(memcmp(out, expected, sizeof(expected)) == 0);

    /* Multi-block stored deflate (> 65535 bytes) */
    {
        size_t big_len = 70000U;
        uint8_t* big = (uint8_t*)malloc(big_len);
        size_t cap = isurus_cmp_gzip_compress_bound(big_len);
        uint8_t* gz = (uint8_t*)malloc(cap);
        uint8_t* rt = (uint8_t*)malloc(big_len);
        size_t gl = 0, rl = 0;
        assert(big && gz && rt);
        fill_prng(big, big_len, 0x55AA33CCU);
        assert(isurus_cmp_gzip_compress(big, big_len, gz, cap, &gl) == ISURUS_CMP_OK);
        assert(isurus_cmp_gzip_decompress(gz, gl, rt, big_len, &rl) == ISURUS_CMP_OK);
        assert(rl == big_len);
        assert(memcmp(big, rt, big_len) == 0);
        free(big);
        free(gz);
        free(rt);
    }

    printf("PASS test_gzip_dynamic_huffman_and_multiblock\n");
}

int main(void) {
    test_crc32();
    test_lz4_roundtrip();
    test_lz4_malformed();
    test_gzip_deflate_roundtrip();
    test_gzip_dynamic_huffman_and_multiblock();
    printf("ALL COMPRESS TESTS PASSED\n");
    return 0;
}
