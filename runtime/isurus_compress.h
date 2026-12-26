/* Native Streaming Compression: LZ4 Block & RFC 1951/1952 Gzip/Deflate Codec
 * for Isurus (strict ISO C99).
 *
 * Features:
 *   - LZ4 Block compressor (4096-entry / 16KB hash-table match finder, full
 *     token/literal/offset/match-length encoding) and hardened bounds-checked
 *     decompressor (safe overlapping RLE match copy, rejects OOB offset 0,
 *     truncated stream, integer overflow, and output buffer overflow).
 *   - IEEE 802.3 CRC32 (polynomial 0xEDB88320, check vector "123456789" ==
 *     0xCBF43926).
 *   - RFC 1951 Deflate compressor (stored + LZ77 fixed-Huffman blocks, picks
 *     smaller encoding) and decompressor (stored + fixed-Huffman +
 *     dynamic-Huffman blocks).
 *   - RFC 1952 Gzip wrapper (1F 8B 08 header, skips optional header fields,
 *     CRC32 + ISIZE trailer verification).
 *   - Header-only, ALL functions static inline, zero external dependencies,
 *     zero -lm dependency, co-includable with isurus_rt.h.
 */

#ifndef ISURUS_COMPRESS_H
#define ISURUS_COMPRESS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Error codes ---- */

#define ISURUS_CMP_OK             0
#define ISURUS_CMP_ERR_ARG        (-1)
#define ISURUS_CMP_ERR_TRUNCATED  (-2)
#define ISURUS_CMP_ERR_OVERFLOW   (-3)
#define ISURUS_CMP_ERR_CORRUPT    (-4)
#define ISURUS_CMP_ERR_HEADER     (-5)
#define ISURUS_CMP_ERR_CRC        (-6)
#define ISURUS_CMP_ERR_ISIZE      (-7)

/* ---- Internal little-endian helpers ---- */

static inline uint16_t isurus_cmp_read_le16_(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t isurus_cmp_read_le32_(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void isurus_cmp_write_le16_(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void isurus_cmp_write_le32_(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* ---- 1. IEEE CRC32 (0xEDB88320) ---- */

static inline uint32_t isurus_cmp_crc32_update(uint32_t crc,
                                               const uint8_t* data,
                                               size_t len) {
    static const uint32_t tbl[16] = {
        0x00000000U, 0x1DB71064U, 0x3B6E20C8U, 0x26D930ACU,
        0x76DC4190U, 0x6B6B51F4U, 0x4DB26158U, 0x5005713CU,
        0xEDB88320U, 0xF00F9344U, 0xD6D6A3E8U, 0xCB61B38CU,
        0x9B64C2B0U, 0x86D3D2D4U, 0xA00AE278U, 0xBDBDF21CU
    };
    size_t i;
    if (!data && len > 0) {
        return crc;
    }
    crc = ~crc;
    for (i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        crc = (crc >> 4) ^ tbl[crc & 0x0FU];
        crc = (crc >> 4) ^ tbl[crc & 0x0FU];
    }
    return ~crc;
}

static inline uint32_t isurus_cmp_crc32(const uint8_t* data, size_t len) {
    return isurus_cmp_crc32_update(0U, data, len);
}

/* ---- 2. LZ4 Block Codec ---- */

#define ISURUS_CMP_LZ4_HASH_BITS  12U
#define ISURUS_CMP_LZ4_HASH_SIZE  (1U << ISURUS_CMP_LZ4_HASH_BITS) /* 4096 entries = 16KB */
#define ISURUS_CMP_LZ4_MIN_MATCH  4U
#define ISURUS_CMP_LZ4_LAST_LITS  5U
#define ISURUS_CMP_LZ4_MF_LIMIT   12U
#define ISURUS_CMP_LZ4_MAX_DIST   65535U

static inline uint32_t isurus_cmp_lz4_hash_(const uint8_t* p) {
    uint32_t v = isurus_cmp_read_le32_(p);
    return (v * 2654435761U) >> (32U - ISURUS_CMP_LZ4_HASH_BITS);
}

static inline size_t isurus_cmp_lz4_compress_bound(size_t src_len) {
    return src_len + (src_len / 255U) + 16U;
}

static inline int isurus_cmp_lz4_emit_literals_(uint8_t* dst,
                                                size_t dst_cap,
                                                size_t* dst_pos,
                                                const uint8_t* lits,
                                                size_t lit_len,
                                                size_t* token_pos_out) {
    size_t pos = *dst_pos;
    uint8_t tok;
    size_t rem;

    if (pos >= dst_cap) {
        return ISURUS_CMP_ERR_OVERFLOW;
    }
    if (token_pos_out) {
        *token_pos_out = pos;
    }
    if (lit_len >= 15U) {
        tok = 0xF0U;
        dst[pos++] = tok;
        rem = lit_len - 15U;
        while (rem >= 255U) {
            if (pos >= dst_cap) {
                return ISURUS_CMP_ERR_OVERFLOW;
            }
            dst[pos++] = 255U;
            rem -= 255U;
        }
        if (pos >= dst_cap) {
            return ISURUS_CMP_ERR_OVERFLOW;
        }
        dst[pos++] = (uint8_t)rem;
    } else {
        tok = (uint8_t)(lit_len << 4);
        dst[pos++] = tok;
    }

    if (lit_len > dst_cap - pos) {
        return ISURUS_CMP_ERR_OVERFLOW;
    }
    if (lit_len > 0) {
        memcpy(dst + pos, lits, lit_len);
        pos += lit_len;
    }
    *dst_pos = pos;
    return ISURUS_CMP_OK;
}

static inline int isurus_cmp_lz4_compress(const uint8_t* src,
                                          size_t src_len,
                                          uint8_t* dst,
                                          size_t dst_cap,
                                          size_t* out_len) {
    uint32_t ht[ISURUS_CMP_LZ4_HASH_SIZE];
    size_t ip = 0;
    size_t anchor = 0;
    size_t op = 0;
    size_t mflimit;

    if (!out_len) {
        return ISURUS_CMP_ERR_ARG;
    }
    *out_len = 0;
    if ((!src && src_len > 0) || (!dst && dst_cap > 0)) {
        return ISURUS_CMP_ERR_ARG;
    }
    if (src_len == 0) {
        return ISURUS_CMP_OK;
    }

    memset(ht, 0, sizeof(ht));

    if (src_len < ISURUS_CMP_LZ4_MF_LIMIT + 1U) {
        int rc = isurus_cmp_lz4_emit_literals_(dst, dst_cap, &op, src, src_len, NULL);
        if (rc != ISURUS_CMP_OK) {
            return rc;
        }
        *out_len = op;
        return ISURUS_CMP_OK;
    }

    mflimit = src_len - ISURUS_CMP_LZ4_MF_LIMIT;

    while (ip <= mflimit) {
        uint32_t h = isurus_cmp_lz4_hash_(src + ip);
        uint32_t ref_plus1 = ht[h];
        ht[h] = (uint32_t)(ip + 1U);

        if (ref_plus1 != 0U) {
            size_t ref = (size_t)(ref_plus1 - 1U);
            size_t dist = ip - ref;
            if (dist > 0U && dist <= ISURUS_CMP_LZ4_MAX_DIST &&
                isurus_cmp_read_le32_(src + ref) == isurus_cmp_read_le32_(src + ip)) {
                size_t match_len = ISURUS_CMP_LZ4_MIN_MATCH;
                size_t match_limit = src_len - ISURUS_CMP_LZ4_LAST_LITS;
                size_t token_pos = 0;
                size_t ml_enc;
                int rc;

                while (ip + match_len < match_limit &&
                       src[ref + match_len] == src[ip + match_len]) {
                    match_len++;
                }

                rc = isurus_cmp_lz4_emit_literals_(dst, dst_cap, &op,
                                                   src + anchor, ip - anchor,
                                                   &token_pos);
                if (rc != ISURUS_CMP_OK) {
                    return rc;
                }

                if (dst_cap - op < 2U) {
                    return ISURUS_CMP_ERR_OVERFLOW;
                }
                isurus_cmp_write_le16_(dst + op, (uint16_t)dist);
                op += 2U;

                ml_enc = match_len - ISURUS_CMP_LZ4_MIN_MATCH;
                if (ml_enc >= 15U) {
                    size_t rem = ml_enc - 15U;
                    dst[token_pos] |= 0x0FU;
                    while (rem >= 255U) {
                        if (op >= dst_cap) {
                            return ISURUS_CMP_ERR_OVERFLOW;
                        }
                        dst[op++] = 255U;
                        rem -= 255U;
                    }
                    if (op >= dst_cap) {
                        return ISURUS_CMP_ERR_OVERFLOW;
                    }
                    dst[op++] = (uint8_t)rem;
                } else {
                    dst[token_pos] |= (uint8_t)ml_enc;
                }

                ip += match_len;
                anchor = ip;
                if (ip <= mflimit) {
                    ht[isurus_cmp_lz4_hash_(src + ip - 2U)] = (uint32_t)(ip - 1U);
                }
                continue;
            }
        }
        ip++;
    }

    if (anchor < src_len) {
        int rc = isurus_cmp_lz4_emit_literals_(dst, dst_cap, &op,
                                               src + anchor, src_len - anchor,
                                               NULL);
        if (rc != ISURUS_CMP_OK) {
            return rc;
        }
    }

    *out_len = op;
    return ISURUS_CMP_OK;
}

static inline int isurus_cmp_lz4_decompress(const uint8_t* src,
                                            size_t src_len,
                                            uint8_t* dst,
                                            size_t dst_cap,
                                            size_t* out_len) {
    size_t ip = 0;
    size_t op = 0;

    if (!out_len) {
        return ISURUS_CMP_ERR_ARG;
    }
    *out_len = 0;
    if ((!src && src_len > 0) || (!dst && dst_cap > 0)) {
        return ISURUS_CMP_ERR_ARG;
    }
    if (src_len == 0) {
        return ISURUS_CMP_OK;
    }

    for (;;) {
        uint8_t token;
        size_t lit_len;
        size_t offset;
        size_t match_len;
        size_t match_src;
        size_t i;

        if (ip >= src_len) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        token = src[ip++];
        lit_len = (size_t)(token >> 4);
        if (lit_len == 15U) {
            uint8_t s;
            do {
                if (ip >= src_len) {
                    return ISURUS_CMP_ERR_TRUNCATED;
                }
                s = src[ip++];
                if (lit_len > SIZE_MAX - (size_t)s) {
                    return ISURUS_CMP_ERR_OVERFLOW;
                }
                lit_len += (size_t)s;
            } while (s == 255U);
        }

        if (lit_len > src_len - ip) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        if (lit_len > dst_cap - op) {
            return ISURUS_CMP_ERR_OVERFLOW;
        }
        if (lit_len > 0) {
            memcpy(dst + op, src + ip, lit_len);
            ip += lit_len;
            op += lit_len;
        }

        /* End of block occurs right after trailing literals. */
        if (ip == src_len) {
            break;
        }

        if (src_len - ip < 2U) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        offset = (size_t)isurus_cmp_read_le16_(src + ip);
        ip += 2U;

        if (offset == 0U || offset > op) {
            return ISURUS_CMP_ERR_CORRUPT;
        }

        match_len = (size_t)(token & 0x0FU);
        if (match_len == 15U) {
            uint8_t s;
            do {
                if (ip >= src_len) {
                    return ISURUS_CMP_ERR_TRUNCATED;
                }
                s = src[ip++];
                if (match_len > SIZE_MAX - (size_t)s) {
                    return ISURUS_CMP_ERR_OVERFLOW;
                }
                match_len += (size_t)s;
            } while (s == 255U);
        }
        if (match_len > SIZE_MAX - ISURUS_CMP_LZ4_MIN_MATCH) {
            return ISURUS_CMP_ERR_OVERFLOW;
        }
        match_len += ISURUS_CMP_LZ4_MIN_MATCH;

        if (match_len > dst_cap - op) {
            return ISURUS_CMP_ERR_OVERFLOW;
        }

        /* Byte-by-byte copy handles overlapping RLE matches safely. */
        match_src = op - offset;
        for (i = 0; i < match_len; i++) {
            dst[op + i] = dst[match_src + i];
        }
        op += match_len;
    }

    *out_len = op;
    return ISURUS_CMP_OK;
}

/* ---- 3. RFC 1951 Deflate + RFC 1952 Gzip ---- */

typedef struct {
    uint8_t* dst;
    size_t cap;
    size_t pos;
    uint32_t bit_buf;
    int bit_cnt;
    int overflow;
} isurus_cmp_bitw_t;

typedef struct {
    const uint8_t* src;
    size_t len;
    size_t pos;
    uint32_t bit_buf;
    int bit_cnt;
} isurus_cmp_bitr_t;

static inline void isurus_cmp_bitw_init_(isurus_cmp_bitw_t* bw,
                                         uint8_t* dst,
                                         size_t cap) {
    bw->dst = dst;
    bw->cap = cap;
    bw->pos = 0;
    bw->bit_buf = 0U;
    bw->bit_cnt = 0;
    bw->overflow = 0;
}

static inline void isurus_cmp_bitw_put_(isurus_cmp_bitw_t* bw,
                                        uint32_t val,
                                        int nbits) {
    if (bw->overflow || nbits <= 0) {
        return;
    }
    bw->bit_buf |= (val << bw->bit_cnt);
    bw->bit_cnt += nbits;
    while (bw->bit_cnt >= 8) {
        if (bw->pos >= bw->cap) {
            bw->overflow = 1;
            return;
        }
        bw->dst[bw->pos++] = (uint8_t)(bw->bit_buf & 0xFFU);
        bw->bit_buf >>= 8;
        bw->bit_cnt -= 8;
    }
}

static inline void isurus_cmp_bitw_put_msb_(isurus_cmp_bitw_t* bw,
                                            uint32_t code,
                                            int nbits) {
    uint32_t rev = 0U;
    int i;
    for (i = 0; i < nbits; i++) {
        rev = (rev << 1) | (code & 1U);
        code >>= 1;
    }
    isurus_cmp_bitw_put_(bw, rev, nbits);
}

static inline void isurus_cmp_bitw_align_(isurus_cmp_bitw_t* bw) {
    if (bw->overflow) {
        return;
    }
    if (bw->bit_cnt > 0) {
        if (bw->pos >= bw->cap) {
            bw->overflow = 1;
            return;
        }
        bw->dst[bw->pos++] = (uint8_t)(bw->bit_buf & 0xFFU);
        bw->bit_buf = 0U;
        bw->bit_cnt = 0;
    }
}

static inline void isurus_cmp_bitw_write_bytes_(isurus_cmp_bitw_t* bw,
                                                const uint8_t* data,
                                                size_t len) {
    if (bw->overflow) {
        return;
    }
    if (len > bw->cap - bw->pos) {
        bw->overflow = 1;
        return;
    }
    if (len > 0) {
        memcpy(bw->dst + bw->pos, data, len);
        bw->pos += len;
    }
}

static inline void isurus_cmp_bitr_init_(isurus_cmp_bitr_t* br,
                                         const uint8_t* src,
                                         size_t len) {
    br->src = src;
    br->len = len;
    br->pos = 0;
    br->bit_buf = 0U;
    br->bit_cnt = 0;
}

static inline int isurus_cmp_bitr_get_(isurus_cmp_bitr_t* br,
                                       int nbits,
                                       uint32_t* out) {
    uint32_t mask;
    if (nbits == 0) {
        *out = 0U;
        return ISURUS_CMP_OK;
    }
    while (br->bit_cnt < nbits) {
        if (br->pos >= br->len) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        br->bit_buf |= ((uint32_t)br->src[br->pos++]) << br->bit_cnt;
        br->bit_cnt += 8;
    }
    mask = (nbits == 32) ? 0xFFFFFFFFU : ((1U << nbits) - 1U);
    *out = br->bit_buf & mask;
    br->bit_buf >>= nbits;
    br->bit_cnt -= nbits;
    return ISURUS_CMP_OK;
}

static inline void isurus_cmp_bitr_align_(isurus_cmp_bitr_t* br) {
    int drop = br->bit_cnt & 7;
    br->bit_buf >>= drop;
    br->bit_cnt -= drop;
}

/* Fixed Huffman encoding helpers */

static inline void isurus_cmp_emit_fixed_lit_(isurus_cmp_bitw_t* bw,
                                              uint32_t sym) {
    if (sym <= 143U) {
        isurus_cmp_bitw_put_msb_(bw, 0x30U + sym, 8);
    } else if (sym <= 255U) {
        isurus_cmp_bitw_put_msb_(bw, 0x190U + (sym - 144U), 9);
    } else if (sym <= 279U) {
        isurus_cmp_bitw_put_msb_(bw, sym - 256U, 7);
    } else {
        isurus_cmp_bitw_put_msb_(bw, 0xC0U + (sym - 280U), 8);
    }
}

static inline void isurus_cmp_emit_fixed_len_(isurus_cmp_bitw_t* bw,
                                              uint32_t length) {
    static const uint16_t len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    int i;
    for (i = 28; i >= 0; i--) {
        if (length >= (uint32_t)len_base[i]) {
            isurus_cmp_emit_fixed_lit_(bw, (uint32_t)(257 + i));
            if (len_extra[i] > 0) {
                isurus_cmp_bitw_put_(bw, length - (uint32_t)len_base[i],
                                     (int)len_extra[i]);
            }
            return;
        }
    }
}

static inline void isurus_cmp_emit_fixed_dist_(isurus_cmp_bitw_t* bw,
                                               uint32_t dist) {
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    int i;
    for (i = 29; i >= 0; i--) {
        if (dist >= (uint32_t)dist_base[i]) {
            isurus_cmp_bitw_put_msb_(bw, (uint32_t)i, 5);
            if (dist_extra[i] > 0) {
                isurus_cmp_bitw_put_(bw, dist - (uint32_t)dist_base[i],
                                     (int)dist_extra[i]);
            }
            return;
        }
    }
}

static inline int isurus_cmp_deflate_stored_(const uint8_t* src,
                                             size_t src_len,
                                             uint8_t* dst,
                                             size_t dst_cap,
                                             size_t* out_len) {
    isurus_cmp_bitw_t bw;
    size_t pos = 0;

    isurus_cmp_bitw_init_(&bw, dst, dst_cap);
    do {
        size_t chunk = src_len - pos;
        uint32_t bfinal;
        if (chunk > 65535U) {
            chunk = 65535U;
        }
        bfinal = (pos + chunk == src_len) ? 1U : 0U;
        isurus_cmp_bitw_put_(&bw, bfinal, 1);
        isurus_cmp_bitw_put_(&bw, 0U, 2); /* BTYPE=00 stored */
        isurus_cmp_bitw_align_(&bw);
        if (bw.overflow || bw.cap - bw.pos < 4U) {
            return ISURUS_CMP_ERR_OVERFLOW;
        }
        isurus_cmp_write_le16_(bw.dst + bw.pos, (uint16_t)chunk);
        isurus_cmp_write_le16_(bw.dst + bw.pos + 2U, (uint16_t)(~chunk & 0xFFFFU));
        bw.pos += 4U;
        isurus_cmp_bitw_write_bytes_(&bw, src + pos, chunk);
        pos += chunk;
    } while (pos < src_len && !bw.overflow);

    if (bw.overflow) {
        return ISURUS_CMP_ERR_OVERFLOW;
    }
    *out_len = bw.pos;
    return ISURUS_CMP_OK;
}

static inline int isurus_cmp_deflate_fixed_(const uint8_t* src,
                                            size_t src_len,
                                            uint8_t* dst,
                                            size_t dst_cap,
                                            size_t* out_len) {
    uint32_t ht[ISURUS_CMP_LZ4_HASH_SIZE];
    isurus_cmp_bitw_t bw;
    size_t i = 0;

    memset(ht, 0, sizeof(ht));
    isurus_cmp_bitw_init_(&bw, dst, dst_cap);

    isurus_cmp_bitw_put_(&bw, 1U, 1); /* BFINAL=1 */
    isurus_cmp_bitw_put_(&bw, 1U, 2); /* BTYPE=01 fixed Huffman */

    while (i < src_len && !bw.overflow) {
        size_t best_len = 0;
        size_t best_dist = 0;

        if (src_len - i >= 3U) {
            uint32_t h = (((uint32_t)src[i] << 16) ^
                          ((uint32_t)src[i + 1U] << 8) ^
                          (uint32_t)src[i + 2U]);
            uint32_t idx = (h * 2654435761U) >> (32U - ISURUS_CMP_LZ4_HASH_BITS);
            uint32_t ref_plus1 = ht[idx];
            ht[idx] = (uint32_t)(i + 1U);

            if (ref_plus1 != 0U) {
                size_t ref = (size_t)(ref_plus1 - 1U);
                size_t dist = i - ref;
                if (dist > 0U && dist <= 32768U &&
                    src[ref] == src[i] &&
                    src[ref + 1U] == src[i + 1U] &&
                    src[ref + 2U] == src[i + 2U]) {
                    size_t max_len = src_len - i;
                    size_t ml = 3U;
                    if (max_len > 258U) {
                        max_len = 258U;
                    }
                    while (ml < max_len && src[ref + ml] == src[i + ml]) {
                        ml++;
                    }
                    best_len = ml;
                    best_dist = dist;
                }
            }
        }

        if (best_len >= 3U) {
            size_t k;
            isurus_cmp_emit_fixed_len_(&bw, (uint32_t)best_len);
            isurus_cmp_emit_fixed_dist_(&bw, (uint32_t)best_dist);
            for (k = 1U; k < best_len; k++) {
                if (i + k + 2U < src_len) {
                    uint32_t h = (((uint32_t)src[i + k] << 16) ^
                                  ((uint32_t)src[i + k + 1U] << 8) ^
                                  (uint32_t)src[i + k + 2U]);
                    uint32_t idx = (h * 2654435761U) >> (32U - ISURUS_CMP_LZ4_HASH_BITS);
                    ht[idx] = (uint32_t)(i + k + 1U);
                }
            }
            i += best_len;
        } else {
            isurus_cmp_emit_fixed_lit_(&bw, (uint32_t)src[i]);
            i++;
        }
    }

    isurus_cmp_emit_fixed_lit_(&bw, 256U); /* End of block */
    isurus_cmp_bitw_align_(&bw);

    if (bw.overflow) {
        return ISURUS_CMP_ERR_OVERFLOW;
    }
    *out_len = bw.pos;
    return ISURUS_CMP_OK;
}

static inline size_t isurus_cmp_deflate_compress_bound(size_t src_len) {
    size_t blocks = (src_len / 65535U) + 1U;
    return src_len + blocks * 5U + 8U;
}

static inline int isurus_cmp_deflate_compress(const uint8_t* src,
                                              size_t src_len,
                                              uint8_t* dst,
                                              size_t dst_cap,
                                              size_t* out_len) {
    size_t fixed_len = 0;
    size_t stored_len = 0;
    int rc;

    if (!out_len) {
        return ISURUS_CMP_ERR_ARG;
    }
    *out_len = 0;
    if ((!src && src_len > 0) || (!dst && dst_cap > 0)) {
        return ISURUS_CMP_ERR_ARG;
    }
    if (src_len == 0) {
        return isurus_cmp_deflate_stored_(src, 0, dst, dst_cap, out_len);
    }

    rc = isurus_cmp_deflate_fixed_(src, src_len, dst, dst_cap, &fixed_len);
    if (rc == ISURUS_CMP_OK) {
        size_t blocks = (src_len / 65535U) + 1U;
        size_t stored_size = src_len + blocks * 5U;
        if (fixed_len <= stored_size) {
            *out_len = fixed_len;
            return ISURUS_CMP_OK;
        }
    }

    rc = isurus_cmp_deflate_stored_(src, src_len, dst, dst_cap, &stored_len);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }
    *out_len = stored_len;
    return ISURUS_CMP_OK;
}

/* Canonical Huffman decoder for RFC 1951 Inflate */

#define ISURUS_CMP_MAX_BITS   15
#define ISURUS_CMP_MAX_LCODES 286
#define ISURUS_CMP_MAX_DCODES 30

typedef struct {
    int16_t count[ISURUS_CMP_MAX_BITS + 1];
    int16_t symbol[320];
    int num_syms;
} isurus_cmp_huff_t;

static inline int isurus_cmp_huff_build_(isurus_cmp_huff_t* h,
                                         const uint8_t* lengths,
                                         int n) {
    int16_t offs[ISURUS_CMP_MAX_BITS + 1];
    int i, left;

    if (n <= 0 || n > 320) {
        return ISURUS_CMP_ERR_CORRUPT;
    }
    h->num_syms = n;
    for (i = 0; i <= ISURUS_CMP_MAX_BITS; i++) {
        h->count[i] = 0;
    }
    for (i = 0; i < n; i++) {
        if (lengths[i] > ISURUS_CMP_MAX_BITS) {
            return ISURUS_CMP_ERR_CORRUPT;
        }
        h->count[lengths[i]]++;
    }
    if (h->count[0] == n) {
        return ISURUS_CMP_OK;
    }

    left = 1;
    for (i = 1; i <= ISURUS_CMP_MAX_BITS; i++) {
        left <<= 1;
        left -= (int)h->count[i];
        if (left < 0) {
            return ISURUS_CMP_ERR_CORRUPT; /* Over-subscribed tree */
        }
    }

    offs[1] = 0;
    for (i = 1; i < ISURUS_CMP_MAX_BITS; i++) {
        offs[i + 1] = (int16_t)(offs[i] + h->count[i]);
    }
    for (i = 0; i < n; i++) {
        if (lengths[i] != 0) {
            h->symbol[offs[lengths[i]]++] = (int16_t)i;
        }
    }
    return ISURUS_CMP_OK;
}

static inline int isurus_cmp_huff_decode_(isurus_cmp_bitr_t* br,
                                          const isurus_cmp_huff_t* h,
                                          int* sym_out) {
    int code = 0;
    int first = 0;
    int index = 0;
    int len;

    for (len = 1; len <= ISURUS_CMP_MAX_BITS; len++) {
        uint32_t bit = 0U;
        int rc = isurus_cmp_bitr_get_(br, 1, &bit);
        if (rc != ISURUS_CMP_OK) {
            return rc;
        }
        code |= (int)bit;
        {
            int cnt = (int)h->count[len];
            if (code - cnt < first) {
                *sym_out = (int)h->symbol[index + (code - first)];
                return ISURUS_CMP_OK;
            }
            index += cnt;
            first += cnt;
            first <<= 1;
            code <<= 1;
        }
    }
    return ISURUS_CMP_ERR_CORRUPT;
}

static inline int isurus_cmp_inflate_codes_(isurus_cmp_bitr_t* br,
                                            const isurus_cmp_huff_t* lencode,
                                            const isurus_cmp_huff_t* distcode,
                                            uint8_t* dst,
                                            size_t dst_cap,
                                            size_t* op_io) {
    static const uint16_t len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    size_t op = *op_io;

    for (;;) {
        int sym = 0;
        int rc = isurus_cmp_huff_decode_(br, lencode, &sym);
        if (rc != ISURUS_CMP_OK) {
            return rc;
        }
        if (sym < 0) {
            return ISURUS_CMP_ERR_CORRUPT;
        }
        if (sym < 256) {
            if (op >= dst_cap) {
                return ISURUS_CMP_ERR_OVERFLOW;
            }
            dst[op++] = (uint8_t)sym;
        } else if (sym == 256) {
            break;
        } else {
            uint32_t extra = 0U;
            size_t match_len;
            int dsym = 0;
            size_t dist;
            size_t match_src;
            size_t i;

            sym -= 257;
            if (sym >= 29) {
                return ISURUS_CMP_ERR_CORRUPT;
            }
            rc = isurus_cmp_bitr_get_(br, (int)len_extra[sym], &extra);
            if (rc != ISURUS_CMP_OK) {
                return rc;
            }
            match_len = (size_t)len_base[sym] + (size_t)extra;

            rc = isurus_cmp_huff_decode_(br, distcode, &dsym);
            if (rc != ISURUS_CMP_OK) {
                return rc;
            }
            if (dsym < 0 || dsym >= 30) {
                return ISURUS_CMP_ERR_CORRUPT;
            }
            extra = 0U;
            rc = isurus_cmp_bitr_get_(br, (int)dist_extra[dsym], &extra);
            if (rc != ISURUS_CMP_OK) {
                return rc;
            }
            dist = (size_t)dist_base[dsym] + (size_t)extra;

            if (dist == 0U || dist > op) {
                return ISURUS_CMP_ERR_CORRUPT;
            }
            if (match_len > dst_cap - op) {
                return ISURUS_CMP_ERR_OVERFLOW;
            }
            match_src = op - dist;
            for (i = 0; i < match_len; i++) {
                dst[op + i] = dst[match_src + i];
            }
            op += match_len;
        }
    }

    *op_io = op;
    return ISURUS_CMP_OK;
}

static inline int isurus_cmp_inflate_fixed_block_(isurus_cmp_bitr_t* br,
                                                  uint8_t* dst,
                                                  size_t dst_cap,
                                                  size_t* op_io) {
    uint8_t lit_lens[288];
    uint8_t dist_lens[32];
    isurus_cmp_huff_t lencode, distcode;
    int i, rc;

    for (i = 0; i < 144; i++) lit_lens[i] = 8;
    for (; i < 256; i++) lit_lens[i] = 9;
    for (; i < 280; i++) lit_lens[i] = 7;
    for (; i < 288; i++) lit_lens[i] = 8;
    for (i = 0; i < 32; i++) dist_lens[i] = 5;

    rc = isurus_cmp_huff_build_(&lencode, lit_lens, 288);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }
    rc = isurus_cmp_huff_build_(&distcode, dist_lens, 32);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }
    return isurus_cmp_inflate_codes_(br, &lencode, &distcode, dst, dst_cap, op_io);
}

static inline int isurus_cmp_inflate_dynamic_block_(isurus_cmp_bitr_t* br,
                                                    uint8_t* dst,
                                                    size_t dst_cap,
                                                    size_t* op_io) {
    static const uint8_t order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    uint32_t v = 0U;
    int nlen, ndist, ncode;
    int i, rc;
    uint8_t lengths[320];
    isurus_cmp_huff_t cl_huff, lencode, distcode;

    if ((rc = isurus_cmp_bitr_get_(br, 5, &v)) != ISURUS_CMP_OK) return rc;
    nlen = (int)v + 257;
    if ((rc = isurus_cmp_bitr_get_(br, 5, &v)) != ISURUS_CMP_OK) return rc;
    ndist = (int)v + 1;
    if ((rc = isurus_cmp_bitr_get_(br, 4, &v)) != ISURUS_CMP_OK) return rc;
    ncode = (int)v + 4;

    if (nlen > ISURUS_CMP_MAX_LCODES || ndist > ISURUS_CMP_MAX_DCODES) {
        return ISURUS_CMP_ERR_CORRUPT;
    }

    memset(lengths, 0, 19);
    for (i = 0; i < ncode; i++) {
        if ((rc = isurus_cmp_bitr_get_(br, 3, &v)) != ISURUS_CMP_OK) return rc;
        lengths[order[i]] = (uint8_t)v;
    }

    rc = isurus_cmp_huff_build_(&cl_huff, lengths, 19);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }

    memset(lengths, 0, (size_t)(nlen + ndist));
    i = 0;
    while (i < nlen + ndist) {
        int sym = 0;
        rc = isurus_cmp_huff_decode_(br, &cl_huff, &sym);
        if (rc != ISURUS_CMP_OK) {
            return rc;
        }
        if (sym < 16) {
            lengths[i++] = (uint8_t)sym;
        } else {
            uint8_t repeat_val = 0;
            int repeat_len = 0;
            uint32_t extra = 0U;
            if (sym == 16) {
                if (i == 0) {
                    return ISURUS_CMP_ERR_CORRUPT;
                }
                repeat_val = lengths[i - 1];
                if ((rc = isurus_cmp_bitr_get_(br, 2, &extra)) != ISURUS_CMP_OK) return rc;
                repeat_len = 3 + (int)extra;
            } else if (sym == 17) {
                repeat_val = 0;
                if ((rc = isurus_cmp_bitr_get_(br, 3, &extra)) != ISURUS_CMP_OK) return rc;
                repeat_len = 3 + (int)extra;
            } else if (sym == 18) {
                repeat_val = 0;
                if ((rc = isurus_cmp_bitr_get_(br, 7, &extra)) != ISURUS_CMP_OK) return rc;
                repeat_len = 11 + (int)extra;
            } else {
                return ISURUS_CMP_ERR_CORRUPT;
            }
            if (i + repeat_len > nlen + ndist) {
                return ISURUS_CMP_ERR_CORRUPT;
            }
            while (repeat_len-- > 0) {
                lengths[i++] = repeat_val;
            }
        }
    }

    if (lengths[256] == 0) {
        return ISURUS_CMP_ERR_CORRUPT; /* Missing end-of-block code */
    }
    rc = isurus_cmp_huff_build_(&lencode, lengths, nlen);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }
    rc = isurus_cmp_huff_build_(&distcode, lengths + nlen, ndist);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }
    return isurus_cmp_inflate_codes_(br, &lencode, &distcode, dst, dst_cap, op_io);
}

static inline int isurus_cmp_deflate_decompress_ex(const uint8_t* src,
                                                   size_t src_len,
                                                   uint8_t* dst,
                                                   size_t dst_cap,
                                                   size_t* out_len,
                                                   size_t* src_consumed) {
    isurus_cmp_bitr_t br;
    size_t op = 0;
    uint32_t bfinal = 0U;

    if (!out_len) {
        return ISURUS_CMP_ERR_ARG;
    }
    *out_len = 0;
    if (src_consumed) {
        *src_consumed = 0;
    }
    if ((!src && src_len > 0) || (!dst && dst_cap > 0)) {
        return ISURUS_CMP_ERR_ARG;
    }

    isurus_cmp_bitr_init_(&br, src, src_len);

    do {
        uint32_t btype = 0U;
        int rc;

        if ((rc = isurus_cmp_bitr_get_(&br, 1, &bfinal)) != ISURUS_CMP_OK) {
            return rc;
        }
        if ((rc = isurus_cmp_bitr_get_(&br, 2, &btype)) != ISURUS_CMP_OK) {
            return rc;
        }

        if (btype == 0U) {
            uint16_t len, nlen;
            isurus_cmp_bitr_align_(&br);
            if (br.bit_cnt != 0) {
                /* Drain whole buffered bytes back into position so read is exact. */
                while (br.bit_cnt >= 8 && br.pos > 0) {
                    br.pos--;
                    br.bit_cnt -= 8;
                }
                br.bit_buf = 0U;
            }
            if (br.len - br.pos < 4U) {
                return ISURUS_CMP_ERR_TRUNCATED;
            }
            len = isurus_cmp_read_le16_(br.src + br.pos);
            nlen = isurus_cmp_read_le16_(br.src + br.pos + 2U);
            br.pos += 4U;
            if (((uint32_t)len + (uint32_t)nlen) != 0xFFFFU) {
                return ISURUS_CMP_ERR_CORRUPT;
            }
            if (br.len - br.pos < (size_t)len) {
                return ISURUS_CMP_ERR_TRUNCATED;
            }
            if ((size_t)len > dst_cap - op) {
                return ISURUS_CMP_ERR_OVERFLOW;
            }
            if (len > 0) {
                memcpy(dst + op, br.src + br.pos, (size_t)len);
                br.pos += (size_t)len;
                op += (size_t)len;
            }
        } else if (btype == 1U) {
            rc = isurus_cmp_inflate_fixed_block_(&br, dst, dst_cap, &op);
            if (rc != ISURUS_CMP_OK) {
                return rc;
            }
        } else if (btype == 2U) {
            rc = isurus_cmp_inflate_dynamic_block_(&br, dst, dst_cap, &op);
            if (rc != ISURUS_CMP_OK) {
                return rc;
            }
        } else {
            return ISURUS_CMP_ERR_CORRUPT; /* Reserved BTYPE=11 */
        }
    } while (!bfinal);

    isurus_cmp_bitr_align_(&br);
    while (br.bit_cnt >= 8 && br.pos > 0) {
        br.pos--;
        br.bit_cnt -= 8;
    }

    *out_len = op;
    if (src_consumed) {
        *src_consumed = br.pos;
    }
    return ISURUS_CMP_OK;
}

static inline int isurus_cmp_deflate_decompress(const uint8_t* src,
                                                size_t src_len,
                                                uint8_t* dst,
                                                size_t dst_cap,
                                                size_t* out_len) {
    return isurus_cmp_deflate_decompress_ex(src, src_len, dst, dst_cap, out_len, NULL);
}

/* ---- RFC 1952 Gzip wrapper ---- */

#define ISURUS_CMP_GZIP_HDR_SIZE     10U
#define ISURUS_CMP_GZIP_TRAILER_SIZE 8U

static inline size_t isurus_cmp_gzip_compress_bound(size_t src_len) {
    return ISURUS_CMP_GZIP_HDR_SIZE +
           isurus_cmp_deflate_compress_bound(src_len) +
           ISURUS_CMP_GZIP_TRAILER_SIZE;
}

static inline int isurus_cmp_gzip_compress(const uint8_t* src,
                                           size_t src_len,
                                           uint8_t* dst,
                                           size_t dst_cap,
                                           size_t* out_len) {
    size_t deflate_len = 0;
    uint32_t crc;
    int rc;

    if (!out_len) {
        return ISURUS_CMP_ERR_ARG;
    }
    *out_len = 0;
    if ((!src && src_len > 0) || !dst) {
        return ISURUS_CMP_ERR_ARG;
    }
    if (dst_cap < ISURUS_CMP_GZIP_HDR_SIZE + ISURUS_CMP_GZIP_TRAILER_SIZE) {
        return ISURUS_CMP_ERR_OVERFLOW;
    }

    /* RFC 1952 header: 1F 8B 08 00 00 00 00 00 00 FF */
    dst[0] = 0x1FU;
    dst[1] = 0x8BU;
    dst[2] = 0x08U;
    dst[3] = 0x00U;
    dst[4] = 0x00U;
    dst[5] = 0x00U;
    dst[6] = 0x00U;
    dst[7] = 0x00U;
    dst[8] = 0x00U;
    dst[9] = 0xFFU;

    rc = isurus_cmp_deflate_compress(
        src, src_len,
        dst + ISURUS_CMP_GZIP_HDR_SIZE,
        dst_cap - ISURUS_CMP_GZIP_HDR_SIZE - ISURUS_CMP_GZIP_TRAILER_SIZE,
        &deflate_len);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }

    crc = isurus_cmp_crc32(src, src_len);
    isurus_cmp_write_le32_(dst + ISURUS_CMP_GZIP_HDR_SIZE + deflate_len, crc);
    isurus_cmp_write_le32_(dst + ISURUS_CMP_GZIP_HDR_SIZE + deflate_len + 4U,
                           (uint32_t)(src_len & 0xFFFFFFFFU));

    *out_len = ISURUS_CMP_GZIP_HDR_SIZE + deflate_len + ISURUS_CMP_GZIP_TRAILER_SIZE;
    return ISURUS_CMP_OK;
}

static inline int isurus_cmp_gzip_decompress(const uint8_t* src,
                                             size_t src_len,
                                             uint8_t* dst,
                                             size_t dst_cap,
                                             size_t* out_len) {
    size_t pos = ISURUS_CMP_GZIP_HDR_SIZE;
    uint8_t flg;
    size_t consumed = 0;
    size_t decoded_len = 0;
    uint32_t expected_crc, expected_isize, actual_crc;
    int rc;

    if (!out_len) {
        return ISURUS_CMP_ERR_ARG;
    }
    *out_len = 0;
    if (!src || (!dst && dst_cap > 0)) {
        return ISURUS_CMP_ERR_ARG;
    }
    if (src_len < ISURUS_CMP_GZIP_HDR_SIZE + ISURUS_CMP_GZIP_TRAILER_SIZE) {
        return ISURUS_CMP_ERR_TRUNCATED;
    }
    if (src[0] != 0x1FU || src[1] != 0x8BU || src[2] != 0x08U) {
        return ISURUS_CMP_ERR_HEADER;
    }
    flg = src[3];
    if ((flg & 0xE0U) != 0U) {
        return ISURUS_CMP_ERR_HEADER; /* Reserved flag bits set */
    }

    /* Skip optional FEXTRA */
    if (flg & 0x04U) {
        uint16_t xlen;
        if (src_len - pos < 2U) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        xlen = isurus_cmp_read_le16_(src + pos);
        pos += 2U;
        if (src_len - pos < (size_t)xlen) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        pos += (size_t)xlen;
    }
    /* Skip optional FNAME */
    if (flg & 0x08U) {
        while (pos < src_len && src[pos] != 0U) {
            pos++;
        }
        if (pos >= src_len) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        pos++;
    }
    /* Skip optional FCOMMENT */
    if (flg & 0x10U) {
        while (pos < src_len && src[pos] != 0U) {
            pos++;
        }
        if (pos >= src_len) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        pos++;
    }
    /* Skip optional FHCRC */
    if (flg & 0x02U) {
        if (src_len - pos < 2U) {
            return ISURUS_CMP_ERR_TRUNCATED;
        }
        pos += 2U;
    }

    if (src_len - pos < ISURUS_CMP_GZIP_TRAILER_SIZE) {
        return ISURUS_CMP_ERR_TRUNCATED;
    }

    rc = isurus_cmp_deflate_decompress_ex(
        src + pos,
        src_len - pos - ISURUS_CMP_GZIP_TRAILER_SIZE,
        dst, dst_cap, &decoded_len, &consumed);
    if (rc != ISURUS_CMP_OK) {
        return rc;
    }

    if (src_len - (pos + consumed) < ISURUS_CMP_GZIP_TRAILER_SIZE) {
        return ISURUS_CMP_ERR_TRUNCATED;
    }

    expected_crc = isurus_cmp_read_le32_(src + pos + consumed);
    expected_isize = isurus_cmp_read_le32_(src + pos + consumed + 4U);
    actual_crc = isurus_cmp_crc32(dst, decoded_len);

    if (actual_crc != expected_crc) {
        return ISURUS_CMP_ERR_CRC;
    }
    if ((uint32_t)(decoded_len & 0xFFFFFFFFU) != expected_isize) {
        return ISURUS_CMP_ERR_ISIZE;
    }

    *out_len = decoded_len;
    return ISURUS_CMP_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_COMPRESS_H */
