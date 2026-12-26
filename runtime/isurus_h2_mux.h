#ifndef ISURUS_H2_MUX_H
#define ISURUS_H2_MUX_H

/*
 * isurus_h2_mux.h - Self-contained RFC 7541 Appendix B Huffman Codec and
 * RFC 9113 HTTP/2 Multiplexed Connection Engine in strict ISO C99.
 *
 * Zero external dependencies. Coexists cleanly with isurus_h2_proto.h and
 * isurus_rt.h. Cross-platform safe (Linux, macOS, Windows).
 */

#include "isurus_h2_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* === RFC 7541 Appendix B: Complete Huffman Code Table (256 bytes + EOS) === */
typedef struct {
    uint32_t code;
    uint8_t  bits;
} isurus_hpack_huff_sym;

#define ISURUS_HPACK_HUFF_SYM_COUNT 257U
#define ISURUS_HPACK_HUFF_EOS       256U

static const isurus_hpack_huff_sym ISURUS_HPACK_HUFF_TABLE[ISURUS_HPACK_HUFF_SYM_COUNT] = {
    { 0x1ff8U,     13U }, /*   0 */
    { 0x7fffd8U,   23U }, /*   1 */
    { 0xfffffe2U,  28U }, /*   2 */
    { 0xfffffe3U,  28U }, /*   3 */
    { 0xfffffe4U,  28U }, /*   4 */
    { 0xfffffe5U,  28U }, /*   5 */
    { 0xfffffe6U,  28U }, /*   6 */
    { 0xfffffe7U,  28U }, /*   7 */
    { 0xfffffe8U,  28U }, /*   8 */
    { 0xffffeaU,   24U }, /*   9 */
    { 0x3ffffffcU, 30U }, /*  10 */
    { 0xfffffe9U,  28U }, /*  11 */
    { 0xfffffeaU,  28U }, /*  12 */
    { 0x3ffffffdU, 30U }, /*  13 */
    { 0xfffffebU,  28U }, /*  14 */
    { 0xfffffecU,  28U }, /*  15 */
    { 0xfffffedU,  28U }, /*  16 */
    { 0xfffffeeU,  28U }, /*  17 */
    { 0xfffffefU,  28U }, /*  18 */
    { 0xffffff0U,  28U }, /*  19 */
    { 0xffffff1U,  28U }, /*  20 */
    { 0xffffff2U,  28U }, /*  21 */
    { 0x3ffffffeU, 30U }, /*  22 */
    { 0xffffff3U,  28U }, /*  23 */
    { 0xffffff4U,  28U }, /*  24 */
    { 0xffffff5U,  28U }, /*  25 */
    { 0xffffff6U,  28U }, /*  26 */
    { 0xffffff7U,  28U }, /*  27 */
    { 0xffffff8U,  28U }, /*  28 */
    { 0xffffff9U,  28U }, /*  29 */
    { 0xffffffaU,  28U }, /*  30 */
    { 0xffffffbU,  28U }, /*  31 */
    { 0x14U,        6U }, /*  32 ' ' */
    { 0x3f8U,      10U }, /*  33 '!' */
    { 0x3f9U,      10U }, /*  34 '"' */
    { 0xffaU,      12U }, /*  35 '#' */
    { 0x1ff9U,     13U }, /*  36 '$' */
    { 0x15U,        6U }, /*  37 '%' */
    { 0xf8U,        8U }, /*  38 '&' */
    { 0x7faU,      11U }, /*  39 ''' */
    { 0x3faU,      10U }, /*  40 '(' */
    { 0x3fbU,      10U }, /*  41 ')' */
    { 0xf9U,        8U }, /*  42 '*' */
    { 0x7fbU,      11U }, /*  43 '+' */
    { 0xfaU,        8U }, /*  44 ',' */
    { 0x16U,        6U }, /*  45 '-' */
    { 0x17U,        6U }, /*  46 '.' */
    { 0x18U,        6U }, /*  47 '/' */
    { 0x0U,         5U }, /*  48 '0' */
    { 0x1U,         5U }, /*  49 '1' */
    { 0x2U,         5U }, /*  50 '2' */
    { 0x19U,        6U }, /*  51 '3' */
    { 0x1aU,        6U }, /*  52 '4' */
    { 0x1bU,        6U }, /*  53 '5' */
    { 0x1cU,        6U }, /*  54 '6' */
    { 0x1dU,        6U }, /*  55 '7' */
    { 0x1eU,        6U }, /*  56 '8' */
    { 0x1fU,        6U }, /*  57 '9' */
    { 0x5cU,        7U }, /*  58 ':' */
    { 0xfbU,        8U }, /*  59 ';' */
    { 0x7ffcU,     15U }, /*  60 '<' */
    { 0x20U,        6U }, /*  61 '=' */
    { 0xffbU,      12U }, /*  62 '>' */
    { 0x3fcU,      10U }, /*  63 '?' */
    { 0x1ffaU,     13U }, /*  64 '@' */
    { 0x21U,        6U }, /*  65 'A' */
    { 0x5dU,        7U }, /*  66 'B' */
    { 0x5eU,        7U }, /*  67 'C' */
    { 0x5fU,        7U }, /*  68 'D' */
    { 0x60U,        7U }, /*  69 'E' */
    { 0x61U,        7U }, /*  70 'F' */
    { 0x62U,        7U }, /*  71 'G' */
    { 0x63U,        7U }, /*  72 'H' */
    { 0x64U,        7U }, /*  73 'I' */
    { 0x65U,        7U }, /*  74 'J' */
    { 0x66U,        7U }, /*  75 'K' */
    { 0x67U,        7U }, /*  76 'L' */
    { 0x68U,        7U }, /*  77 'M' */
    { 0x69U,        7U }, /*  78 'N' */
    { 0x6aU,        7U }, /*  79 'O' */
    { 0x6bU,        7U }, /*  80 'P' */
    { 0x6cU,        7U }, /*  81 'Q' */
    { 0x6dU,        7U }, /*  82 'R' */
    { 0x6eU,        7U }, /*  83 'S' */
    { 0x6fU,        7U }, /*  84 'T' */
    { 0x70U,        7U }, /*  85 'U' */
    { 0x71U,        7U }, /*  86 'V' */
    { 0x72U,        7U }, /*  87 'W' */
    { 0xfcU,        8U }, /*  88 'X' */
    { 0x73U,        7U }, /*  89 'Y' */
    { 0xfdU,        8U }, /*  90 'Z' */
    { 0x1ffbU,     13U }, /*  91 '[' */
    { 0x7fff0U,    19U }, /*  92 '\' */
    { 0x1ffcU,     13U }, /*  93 ']' */
    { 0x3ffcU,     14U }, /*  94 '^' */
    { 0x22U,        6U }, /*  95 '_' */
    { 0x7ffdU,     15U }, /*  96 '`' */
    { 0x3U,         5U }, /*  97 'a' */
    { 0x23U,        6U }, /*  98 'b' */
    { 0x4U,         5U }, /*  99 'c' */
    { 0x24U,        6U }, /* 100 'd' */
    { 0x5U,         5U }, /* 101 'e' */
    { 0x25U,        6U }, /* 102 'f' */
    { 0x26U,        6U }, /* 103 'g' */
    { 0x27U,        6U }, /* 104 'h' */
    { 0x6U,         5U }, /* 105 'i' */
    { 0x74U,        7U }, /* 106 'j' */
    { 0x75U,        7U }, /* 107 'k' */
    { 0x28U,        6U }, /* 108 'l' */
    { 0x29U,        6U }, /* 109 'm' */
    { 0x2aU,        6U }, /* 110 'n' */
    { 0x7U,         5U }, /* 111 'o' */
    { 0x2bU,        6U }, /* 112 'p' */
    { 0x76U,        7U }, /* 113 'q' */
    { 0x2cU,        6U }, /* 114 'r' */
    { 0x8U,         5U }, /* 115 's' */
    { 0x9U,         5U }, /* 116 't' */
    { 0x2dU,        6U }, /* 117 'u' */
    { 0x77U,        7U }, /* 118 'v' */
    { 0x78U,        7U }, /* 119 'w' */
    { 0x79U,        7U }, /* 120 'x' */
    { 0x7aU,        7U }, /* 121 'y' */
    { 0x7bU,        7U }, /* 122 'z' */
    { 0x7ffeU,     15U }, /* 123 '{' */
    { 0x7fcU,      11U }, /* 124 '|' */
    { 0x3ffdU,     14U }, /* 125 '}' */
    { 0x1ffdU,     13U }, /* 126 '~' */
    { 0xffffffcU,  28U }, /* 127 */
    { 0xfffe6U,    20U }, /* 128 */
    { 0x3fffd2U,   22U }, /* 129 */
    { 0xfffe7U,    20U }, /* 130 */
    { 0xfffe8U,    20U }, /* 131 */
    { 0x3fffd3U,   22U }, /* 132 */
    { 0x3fffd4U,   22U }, /* 133 */
    { 0x3fffd5U,   22U }, /* 134 */
    { 0x7fffd9U,   23U }, /* 135 */
    { 0x3fffd6U,   22U }, /* 136 */
    { 0x7fffdaU,   23U }, /* 137 */
    { 0x7fffdbU,   23U }, /* 138 */
    { 0x7fffdcU,   23U }, /* 139 */
    { 0x7fffddU,   23U }, /* 140 */
    { 0x7fffdeU,   23U }, /* 141 */
    { 0xffffebU,   24U }, /* 142 */
    { 0x7fffdfU,   23U }, /* 143 */
    { 0xffffecU,   24U }, /* 144 */
    { 0xffffedU,   24U }, /* 145 */
    { 0x3fffd7U,   22U }, /* 146 */
    { 0x7fffe0U,   23U }, /* 147 */
    { 0xffffeeU,   24U }, /* 148 */
    { 0x7fffe1U,   23U }, /* 149 */
    { 0x7fffe2U,   23U }, /* 150 */
    { 0x7fffe3U,   23U }, /* 151 */
    { 0x7fffe4U,   23U }, /* 152 */
    { 0x1fffdcU,   21U }, /* 153 */
    { 0x3fffd8U,   22U }, /* 154 */
    { 0x7fffe5U,   23U }, /* 155 */
    { 0x3fffd9U,   22U }, /* 156 */
    { 0x7fffe6U,   23U }, /* 157 */
    { 0x7fffe7U,   23U }, /* 158 */
    { 0xffffefU,   24U }, /* 159 */
    { 0x3fffdaU,   22U }, /* 160 */
    { 0x1fffddU,   21U }, /* 161 */
    { 0xfffe9U,    20U }, /* 162 */
    { 0x3fffdbU,   22U }, /* 163 */
    { 0x3fffdcU,   22U }, /* 164 */
    { 0x7fffe8U,   23U }, /* 165 */
    { 0x7fffe9U,   23U }, /* 166 */
    { 0x1fffdeU,   21U }, /* 167 */
    { 0x7fffeaU,   23U }, /* 168 */
    { 0x3fffddU,   22U }, /* 169 */
    { 0x3fffdeU,   22U }, /* 170 */
    { 0xfffff0U,   24U }, /* 171 */
    { 0x1fffdfU,   21U }, /* 172 */
    { 0x3fffdfU,   22U }, /* 173 */
    { 0x7fffebU,   23U }, /* 174 */
    { 0x7fffecU,   23U }, /* 175 */
    { 0x1fffe0U,   21U }, /* 176 */
    { 0x1fffe1U,   21U }, /* 177 */
    { 0x3fffe0U,   22U }, /* 178 */
    { 0x1fffe2U,   21U }, /* 179 */
    { 0x7fffedU,   23U }, /* 180 */
    { 0x3fffe1U,   22U }, /* 181 */
    { 0x7fffeeU,   23U }, /* 182 */
    { 0x7fffefU,   23U }, /* 183 */
    { 0xfffeaU,    20U }, /* 184 */
    { 0x3fffe2U,   22U }, /* 185 */
    { 0x3fffe3U,   22U }, /* 186 */
    { 0x3fffe4U,   22U }, /* 187 */
    { 0x7ffff0U,   23U }, /* 188 */
    { 0x3fffe5U,   22U }, /* 189 */
    { 0x3fffe6U,   22U }, /* 190 */
    { 0x7ffff1U,   23U }, /* 191 */
    { 0x3ffffe0U,  26U }, /* 192 */
    { 0x3ffffe1U,  26U }, /* 193 */
    { 0xfffebU,    20U }, /* 194 */
    { 0x7fff1U,    19U }, /* 195 */
    { 0x3fffe7U,   22U }, /* 196 */
    { 0x7ffff2U,   23U }, /* 197 */
    { 0x3fffe8U,   22U }, /* 198 */
    { 0x1ffffecU,  25U }, /* 199 */
    { 0x3ffffe2U,  26U }, /* 200 */
    { 0x3ffffe3U,  26U }, /* 201 */
    { 0x3ffffe4U,  26U }, /* 202 */
    { 0x7ffffdeU,  27U }, /* 203 */
    { 0x7ffffdfU,  27U }, /* 204 */
    { 0x3ffffe5U,  26U }, /* 205 */
    { 0xfffff1U,   24U }, /* 206 */
    { 0x1ffffedU,  25U }, /* 207 */
    { 0x7fff2U,    19U }, /* 208 */
    { 0x1fffe3U,   21U }, /* 209 */
    { 0x3ffffe6U,  26U }, /* 210 */
    { 0x7ffffe0U,  27U }, /* 211 */
    { 0x7ffffe1U,  27U }, /* 212 */
    { 0x3ffffe7U,  26U }, /* 213 */
    { 0x7ffffe2U,  27U }, /* 214 */
    { 0xfffff2U,   24U }, /* 215 */
    { 0x1fffe4U,   21U }, /* 216 */
    { 0x1fffe5U,   21U }, /* 217 */
    { 0x3ffffe8U,  26U }, /* 218 */
    { 0x3ffffe9U,  26U }, /* 219 */
    { 0xffffffdU,  28U }, /* 220 */
    { 0x7ffffe3U,  27U }, /* 221 */
    { 0x7ffffe4U,  27U }, /* 222 */
    { 0x7ffffe5U,  27U }, /* 223 */
    { 0xfffecU,    20U }, /* 224 */
    { 0xfffff3U,   24U }, /* 225 */
    { 0xfffedU,    20U }, /* 226 */
    { 0x1fffe6U,   21U }, /* 227 */
    { 0x3fffe9U,   22U }, /* 228 */
    { 0x1fffe7U,   21U }, /* 229 */
    { 0x1fffe8U,   21U }, /* 230 */
    { 0x7ffff3U,   23U }, /* 231 */
    { 0x3fffeaU,   22U }, /* 232 */
    { 0x3fffebU,   22U }, /* 233 */
    { 0x1ffffeeU,  25U }, /* 234 */
    { 0x1ffffefU,  25U }, /* 235 */
    { 0xfffff4U,   24U }, /* 236 */
    { 0xfffff5U,   24U }, /* 237 */
    { 0x3ffffeaU,  26U }, /* 238 */
    { 0x7ffff4U,   23U }, /* 239 */
    { 0x3ffffebU,  26U }, /* 240 */
    { 0x7ffffe6U,  27U }, /* 241 */
    { 0x3ffffecU,  26U }, /* 242 */
    { 0x3ffffedU,  26U }, /* 243 */
    { 0x7ffffe7U,  27U }, /* 244 */
    { 0x7ffffe8U,  27U }, /* 245 */
    { 0x7ffffe9U,  27U }, /* 246 */
    { 0x7ffffeaU,  27U }, /* 247 */
    { 0x7ffffebU,  27U }, /* 248 */
    { 0xffffffeU,  28U }, /* 249 */
    { 0x7ffffecU,  27U }, /* 250 */
    { 0x7ffffedU,  27U }, /* 251 */
    { 0x7ffffeeU,  27U }, /* 252 */
    { 0x7ffffefU,  27U }, /* 253 */
    { 0x7fffff0U,  27U }, /* 254 */
    { 0x3ffffeeU,  26U }, /* 255 */
    { 0x3fffffffU, 30U }  /* 256 EOS */
};

/* Compute exact encoded byte length without writing output. */
static inline size_t isurus_hpack_huffman_encoded_len(const uint8_t* src, size_t src_len) {
    if (!src && src_len > 0U) return 0U;
    size_t bits = 0U;
    for (size_t i = 0U; i < src_len; i++) {
        bits += (size_t)ISURUS_HPACK_HUFF_TABLE[src[i]].bits;
    }
    return (bits + 7U) / 8U;
}

static inline int isurus_hpack_huffman_encode(
    const uint8_t* src,
    size_t         src_len,
    uint8_t*       dst,
    size_t         dst_cap,
    size_t*        out_len
) {
    if ((!src && src_len > 0U) || !dst || !out_len) {
        return ISURUS_HPACK_ERR_ARG;
    }
    uint64_t acc = 0ULL;
    unsigned int nbits = 0U;
    size_t pos = 0U;

    for (size_t i = 0U; i < src_len; i++) {
        const isurus_hpack_huff_sym sym = ISURUS_HPACK_HUFF_TABLE[src[i]];
        acc = (acc << sym.bits) | (uint64_t)sym.code;
        nbits += (unsigned int)sym.bits;
        while (nbits >= 8U) {
            if (pos >= dst_cap) return ISURUS_HPACK_ERR_BUFFER;
            nbits -= 8U;
            dst[pos++] = (uint8_t)((acc >> nbits) & 0xFFU);
        }
        if (nbits > 0U) {
            acc &= ((1ULL << nbits) - 1ULL);
        } else {
            acc = 0ULL;
        }
    }

    if (nbits > 0U) {
        if (pos >= dst_cap) return ISURUS_HPACK_ERR_BUFFER;
        unsigned int pad = 8U - nbits;
        uint8_t byte = (uint8_t)((acc << pad) | ((1ULL << pad) - 1ULL));
        dst[pos++] = byte;
    }

    *out_len = pos;
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_huffman_decode(
    const uint8_t* src,
    size_t         src_len,
    uint8_t*       dst,
    size_t         dst_cap,
    size_t*        out_len
) {
    if ((!src && src_len > 0U) || (!dst && dst_cap > 0U) || !out_len) {
        return ISURUS_HPACK_ERR_ARG;
    }

    uint64_t acc = 0ULL;
    unsigned int nbits = 0U;
    size_t pos = 0U;

    for (size_t i = 0U; i < src_len; i++) {
        acc = (acc << 8U) | (uint64_t)src[i];
        nbits += 8U;

        while (nbits >= 5U) {
            bool matched = false;
            for (size_t sym = 0U; sym < ISURUS_HPACK_HUFF_SYM_COUNT; sym++) {
                const unsigned int slen = (unsigned int)ISURUS_HPACK_HUFF_TABLE[sym].bits;
                if (slen > nbits) continue;
                const uint32_t candidate = (uint32_t)((acc >> (nbits - slen)) & ((1ULL << slen) - 1ULL));
                if (candidate == ISURUS_HPACK_HUFF_TABLE[sym].code) {
                    if (sym == ISURUS_HPACK_HUFF_EOS) {
                        /* RFC 7541 Section 5.2: EOS in string literal is a decoding error. */
                        return ISURUS_HPACK_ERR_HUFFMAN;
                    }
                    if (pos >= dst_cap) {
                        return ISURUS_HPACK_ERR_BUFFER;
                    }
                    dst[pos++] = (uint8_t)sym;
                    nbits -= slen;
                    if (nbits > 0U) {
                        acc &= ((1ULL << nbits) - 1ULL);
                    } else {
                        acc = 0ULL;
                    }
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                /* No valid symbol matched. If we already have >= 30 bits buffered,
                 * input cannot be a prefix of any valid code or EOS. */
                if (nbits >= 30U) {
                    return ISURUS_HPACK_ERR_HUFFMAN;
                }
                break;
            }
        }
    }

    /* RFC 7541 Section 5.2: padding must be <= 7 bits and consist solely of 1s. */
    if (nbits > 7U) {
        return ISURUS_HPACK_ERR_HUFFMAN;
    }
    if (nbits > 0U) {
        uint64_t mask = (1ULL << nbits) - 1ULL;
        if ((acc & mask) != mask) {
            return ISURUS_HPACK_ERR_HUFFMAN;
        }
    }

    *out_len = pos;
    return ISURUS_HPACK_OK;
}

/* === RFC 7541 Section 5.2: String Literal Helpers Supporting H=0 & H=1 === */
static inline int isurus_hpack_encode_str_huff(
    const char* str,
    size_t      str_len,
    uint8_t*    dst,
    size_t      dst_cap,
    size_t*     out_len
) {
    if ((!str && str_len > 0U) || !dst || !out_len) {
        return ISURUS_HPACK_ERR_ARG;
    }
    size_t enc_len = isurus_hpack_huffman_encoded_len((const uint8_t*)str, str_len);
    size_t int_len = 0U;
    int rc = isurus_hpack_encode_int((uint64_t)enc_len, 7U, 0x80U, dst, dst_cap, &int_len);
    if (rc != ISURUS_HPACK_OK) return rc;
    size_t actual_len = 0U;
    rc = isurus_hpack_huffman_encode(
        (const uint8_t*)str, str_len, dst + int_len, dst_cap - int_len, &actual_len);
    if (rc != ISURUS_HPACK_OK) return rc;
    *out_len = int_len + actual_len;
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_decode_str_huff(
    const uint8_t* src,
    size_t         src_len,
    char*          dst,
    size_t         dst_cap,
    size_t*        out_str_len,
    size_t*        out_consumed
) {
    if (!src || !out_str_len || !out_consumed || (!dst && dst_cap > 0U)) {
        return ISURUS_HPACK_ERR_ARG;
    }
    if (src_len < 1U) {
        return ISURUS_HPACK_ERR_TRUNCATED;
    }
    bool is_huff = (src[0] & 0x80U) != 0U;
    uint64_t slen = 0U;
    size_t int_consumed = 0U;
    int rc = isurus_hpack_decode_int(src, src_len, 7U, &slen, &int_consumed);
    if (rc != ISURUS_HPACK_OK) return rc;
    if (slen > (uint64_t)(src_len - int_consumed)) {
        return ISURUS_HPACK_ERR_TRUNCATED;
    }
    if (!is_huff) {
        if (slen > (uint64_t)dst_cap) {
            return ISURUS_HPACK_ERR_BUFFER;
        }
        size_t copy_len = (size_t)slen;
        if (copy_len > 0U) {
            memcpy(dst, src + int_consumed, copy_len);
        }
        *out_str_len = copy_len;
        *out_consumed = int_consumed + copy_len;
        return ISURUS_HPACK_OK;
    }
    size_t decoded_len = 0U;
    rc = isurus_hpack_huffman_decode(
        src + int_consumed, (size_t)slen, (uint8_t*)dst, dst_cap, &decoded_len);
    if (rc != ISURUS_HPACK_OK) return rc;
    *out_str_len = decoded_len;
    *out_consumed = int_consumed + (size_t)slen;
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_decode_one_huff(
    isurus_hpack_table*   tbl,
    const uint8_t*        src,
    size_t                src_len,
    char*                 name_buf,
    size_t                name_cap,
    char*                 val_buf,
    size_t                val_cap,
    isurus_hpack_decoded* out,
    size_t*               out_consumed
) {
    if (!src || !out || !out_consumed || src_len < 1U) {
        return ISURUS_HPACK_ERR_TRUNCATED;
    }
    memset(out, 0, sizeof(*out));
    uint8_t b0 = src[0];

    /* 6.1 Indexed Header Field: 1xxxxxxx */
    if ((b0 & 0x80U) != 0U) {
        uint64_t idx = 0U;
        size_t consumed = 0U;
        int rc = isurus_hpack_decode_int(src, src_len, 7U, &idx, &consumed);
        if (rc != ISURUS_HPACK_OK) return rc;
        const char* nm = NULL;
        const char* vl = NULL;
        size_t nl = 0U, vlen = 0U;
        rc = isurus_hpack_lookup(tbl, idx, &nm, &nl, &vl, &vlen);
        if (rc != ISURUS_HPACK_OK) return rc;
        if (nl > name_cap || vlen > val_cap) return ISURUS_HPACK_ERR_BUFFER;
        if (nl > 0U) memcpy(name_buf, nm, nl);
        if (vlen > 0U) memcpy(val_buf, vl, vlen);
        out->name_len = nl;
        out->value_len = vlen;
        *out_consumed = consumed;
        return ISURUS_HPACK_OK;
    }

    /* 6.3 Dynamic Table Size Update: 001xxxxx */
    if ((b0 & 0xE0U) == 0x20U) {
        uint64_t new_sz = 0U;
        size_t consumed = 0U;
        int rc = isurus_hpack_decode_int(src, src_len, 5U, &new_sz, &consumed);
        if (rc != ISURUS_HPACK_OK) return rc;
        if (new_sz > (uint64_t)SIZE_MAX) return ISURUS_HPACK_ERR_OVERFLOW;
        if (tbl) {
            rc = isurus_hpack_table_set_max_size(tbl, (size_t)new_sz);
            if (rc != ISURUS_HPACK_OK) return rc;
        }
        out->is_table_size_update = true;
        out->new_table_size = (size_t)new_sz;
        *out_consumed = consumed;
        return ISURUS_HPACK_OK;
    }

    /* 6.2.1 Incremental Indexing (01xxxxxx), 6.2.2 Without (0000xxxx), 6.2.3 Never (0001xxxx) */
    bool add_to_table = false;
    uint8_t prefix_bits = 4U;
    if ((b0 & 0xC0U) == 0x40U) {
        add_to_table = true;
        prefix_bits = 6U;
    } else if ((b0 & 0xF0U) == 0x10U) {
        out->never_indexed = true;
        prefix_bits = 4U;
    } else {
        prefix_bits = 4U;
    }

    uint64_t name_idx = 0U;
    size_t pos = 0U;
    size_t n = 0U;
    int rc = isurus_hpack_decode_int(src, src_len, prefix_bits, &name_idx, &n);
    if (rc != ISURUS_HPACK_OK) return rc;
    pos += n;

    size_t nl = 0U;
    if (name_idx != 0U) {
        const char* nm = NULL;
        const char* dummy_v = NULL;
        size_t dummy_vl = 0U;
        rc = isurus_hpack_lookup(tbl, name_idx, &nm, &nl, &dummy_v, &dummy_vl);
        if (rc != ISURUS_HPACK_OK) return rc;
        if (nl > name_cap) return ISURUS_HPACK_ERR_BUFFER;
        if (nl > 0U) memcpy(name_buf, nm, nl);
    } else {
        rc = isurus_hpack_decode_str_huff(src + pos, src_len - pos, name_buf, name_cap, &nl, &n);
        if (rc != ISURUS_HPACK_OK) return rc;
        pos += n;
    }

    size_t vlen = 0U;
    rc = isurus_hpack_decode_str_huff(src + pos, src_len - pos, val_buf, val_cap, &vlen, &n);
    if (rc != ISURUS_HPACK_OK) return rc;
    pos += n;

    if (add_to_table && tbl) {
        rc = isurus_hpack_table_add(tbl, name_buf, nl, val_buf, vlen);
        if (rc != ISURUS_HPACK_OK) return rc;
    }

    out->name_len = nl;
    out->value_len = vlen;
    *out_consumed = pos;
    return ISURUS_HPACK_OK;
}

/* === RFC 9113: HTTP/2 Multiplexed Connection Engine === */
#ifndef ISURUS_H2_MUX_MAX_STREAMS
#define ISURUS_H2_MUX_MAX_STREAMS 64U
#endif

typedef enum {
    ISURUS_H2_ROLE_CLIENT = 0,
    ISURUS_H2_ROLE_SERVER = 1
} isurus_h2_role_t;

typedef struct {
    bool             in_use;
    isurus_h2_stream stream;
    uint32_t         bytes_received;
    uint32_t         bytes_sent;
    bool             headers_received;
    bool             end_stream_received;
    bool             end_stream_sent;
} isurus_h2_mux_stream_t;

typedef struct isurus_h2_conn_s isurus_h2_conn_t;

typedef struct {
    void (*on_headers)(isurus_h2_conn_t* conn, uint32_t stream_id,
                       const uint8_t* header_block, size_t len, bool end_stream, void* ctx);
    void (*on_data)(isurus_h2_conn_t* conn, uint32_t stream_id,
                    const uint8_t* data, size_t len, bool end_stream, void* ctx);
    void (*on_rst_stream)(isurus_h2_conn_t* conn, uint32_t stream_id,
                          isurus_h2_error err, void* ctx);
    void (*on_goaway)(isurus_h2_conn_t* conn, uint32_t last_stream_id,
                      isurus_h2_error err, const uint8_t* debug, size_t debug_len, void* ctx);
    void (*on_ping)(isurus_h2_conn_t* conn, const uint8_t opaque[8], bool is_ack, void* ctx);
    void (*on_settings)(isurus_h2_conn_t* conn, bool is_ack, void* ctx);
    void (*on_window_update)(isurus_h2_conn_t* conn, uint32_t stream_id,
                             uint32_t increment, void* ctx);
    void* ctx;
} isurus_h2_mux_callbacks_t;

struct isurus_h2_conn_s {
    isurus_h2_role_t          role;
    isurus_h2_conn            proto;
    isurus_hpack_table        enc_table;
    isurus_hpack_table        dec_table;
    uint32_t                  local_max_concurrent_streams;
    uint32_t                  peer_max_concurrent_streams;
    uint32_t                  local_max_frame_size;
    uint32_t                  peer_max_frame_size;
    uint32_t                  peer_initial_window_size;
    uint32_t                  local_initial_window_size;
    uint32_t                  last_local_stream_id;
    uint32_t                  last_remote_stream_id;
    uint32_t                  next_local_stream_id;
    bool                      goaway_received;
    uint32_t                  goaway_recv_last_stream_id;
    isurus_h2_error           goaway_recv_error;
    bool                      enable_push;
    uint32_t                  ping_ack_pending;
    uint8_t                   last_ping_opaque[8];
    bool                      settings_ack_pending;
    size_t                    active_stream_count;
    isurus_h2_mux_stream_t    streams[ISURUS_H2_MUX_MAX_STREAMS];
    isurus_h2_mux_callbacks_t cb;
};

static inline void isurus_h2_mux_init(
    isurus_h2_conn_t*                conn,
    isurus_h2_role_t                 role,
    uint32_t                         max_concurrent_streams,
    const isurus_h2_mux_callbacks_t* cb
) {
    if (!conn) return;
    memset(conn, 0, sizeof(*conn));
    conn->role = role;
    isurus_h2_conn_init(&conn->proto);
    isurus_hpack_table_init(&conn->enc_table, ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE);
    isurus_hpack_table_init(&conn->dec_table, ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE);
    uint32_t mcs = max_concurrent_streams == 0U ? ISURUS_H2_MUX_MAX_STREAMS : max_concurrent_streams;
    if (mcs > ISURUS_H2_MUX_MAX_STREAMS) mcs = ISURUS_H2_MUX_MAX_STREAMS;
    conn->local_max_concurrent_streams = mcs;
    conn->peer_max_concurrent_streams = ISURUS_H2_MUX_MAX_STREAMS;
    conn->local_max_frame_size = ISURUS_H2_DEFAULT_MAX_FRAME_SIZE;
    conn->peer_max_frame_size = ISURUS_H2_DEFAULT_MAX_FRAME_SIZE;
    conn->peer_initial_window_size = (uint32_t)ISURUS_H2_DEFAULT_INITIAL_WINDOW_SIZE;
    conn->local_initial_window_size = (uint32_t)ISURUS_H2_DEFAULT_INITIAL_WINDOW_SIZE;
    conn->next_local_stream_id = (role == ISURUS_H2_ROLE_CLIENT) ? 1U : 2U;
    conn->enable_push = (role == ISURUS_H2_ROLE_CLIENT);
    if (cb) conn->cb = *cb;
}

static inline void isurus_h2_mux_free(isurus_h2_conn_t* conn) {
    if (!conn) return;
    isurus_hpack_table_free(&conn->enc_table);
    isurus_hpack_table_free(&conn->dec_table);
}

static inline bool isurus_h2_mux_is_active_state(isurus_h2_stream_state st) {
    return st == ISURUS_H2_STATE_OPEN
        || st == ISURUS_H2_STATE_HALF_CLOSED_LOCAL
        || st == ISURUS_H2_STATE_HALF_CLOSED_REMOTE;
}

static inline isurus_h2_mux_stream_t* isurus_h2_mux_find_stream(
    isurus_h2_conn_t* conn,
    uint32_t          stream_id
) {
    if (!conn || stream_id == 0U) return NULL;
    for (size_t i = 0U; i < ISURUS_H2_MUX_MAX_STREAMS; i++) {
        if (conn->streams[i].in_use && conn->streams[i].stream.id == stream_id) {
            return &conn->streams[i];
        }
    }
    return NULL;
}

static inline isurus_h2_mux_stream_t* isurus_h2_mux_alloc_stream(
    isurus_h2_conn_t* conn,
    uint32_t          stream_id
) {
    if (!conn || stream_id == 0U) return NULL;
    isurus_h2_mux_stream_t* slot = NULL;
    for (size_t i = 0U; i < ISURUS_H2_MUX_MAX_STREAMS; i++) {
        if (!conn->streams[i].in_use) {
            slot = &conn->streams[i];
            break;
        }
    }
    if (!slot) {
        /* Recycle a closed slot if table is full of completed streams. */
        for (size_t i = 0U; i < ISURUS_H2_MUX_MAX_STREAMS; i++) {
            if (conn->streams[i].in_use && conn->streams[i].stream.state == ISURUS_H2_STATE_CLOSED) {
                slot = &conn->streams[i];
                break;
            }
        }
    }
    if (!slot) return NULL;
    memset(slot, 0, sizeof(*slot));
    slot->in_use = true;
    isurus_h2_stream_init(&slot->stream, stream_id, &conn->proto);
    slot->stream.send_window = (int64_t)conn->peer_initial_window_size;
    slot->stream.recv_window = (int64_t)conn->local_initial_window_size;
    return slot;
}

static inline void isurus_h2_mux_recount_active(isurus_h2_conn_t* conn) {
    if (!conn) return;
    size_t n = 0U;
    for (size_t i = 0U; i < ISURUS_H2_MUX_MAX_STREAMS; i++) {
        if (conn->streams[i].in_use && isurus_h2_mux_is_active_state(conn->streams[i].stream.state)) {
            n++;
        }
    }
    conn->active_stream_count = n;
}

static inline isurus_h2_error isurus_h2_mux_open_stream(
    isurus_h2_conn_t* conn,
    bool              end_stream,
    uint32_t*         out_stream_id
) {
    if (!conn || !out_stream_id) return ISURUS_H2_PROTOCOL_ERROR;
    if (conn->goaway_received || conn->proto.goaway_sent) {
        return ISURUS_H2_REFUSED_STREAM;
    }
    if (conn->active_stream_count >= (size_t)conn->peer_max_concurrent_streams) {
        return ISURUS_H2_REFUSED_STREAM;
    }
    uint32_t sid = conn->next_local_stream_id;
    if (sid > 0x7FFFFFFFU) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    isurus_h2_mux_stream_t* ms = isurus_h2_mux_alloc_stream(conn, sid);
    if (!ms) {
        return ISURUS_H2_REFUSED_STREAM;
    }
    isurus_h2_error err = isurus_h2_stream_transition(&ms->stream, ISURUS_H2_EV_SEND_HEADERS, end_stream);
    if (err != ISURUS_H2_NO_ERROR) {
        ms->in_use = false;
        return err;
    }
    if (end_stream) ms->end_stream_sent = true;
    conn->last_local_stream_id = sid;
    conn->next_local_stream_id = sid + 2U;
    isurus_h2_mux_recount_active(conn);
    *out_stream_id = sid;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_mux_send_data(
    isurus_h2_conn_t* conn,
    uint32_t          stream_id,
    uint32_t          data_len,
    bool              end_stream
) {
    if (!conn || stream_id == 0U) return ISURUS_H2_PROTOCOL_ERROR;
    if (data_len > conn->peer_max_frame_size) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }
    isurus_h2_mux_stream_t* ms = isurus_h2_mux_find_stream(conn, stream_id);
    if (!ms) return ISURUS_H2_STREAM_CLOSED;
    if (ms->stream.state != ISURUS_H2_STATE_OPEN
        && ms->stream.state != ISURUS_H2_STATE_HALF_CLOSED_REMOTE) {
        return ISURUS_H2_STREAM_CLOSED;
    }
    if (data_len > 0U) {
        isurus_h2_error fce = isurus_h2_flow_consume_send(&conn->proto, &ms->stream, data_len);
        if (fce != ISURUS_H2_NO_ERROR) return fce;
        ms->bytes_sent += data_len;
    }
    isurus_h2_error st_err = isurus_h2_stream_transition(&ms->stream, ISURUS_H2_EV_SEND_DATA, end_stream);
    if (st_err != ISURUS_H2_NO_ERROR) return st_err;
    if (end_stream) ms->end_stream_sent = true;
    isurus_h2_mux_recount_active(conn);
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_mux_send_window_update(
    isurus_h2_conn_t* conn,
    uint32_t          stream_id,
    uint32_t          increment
) {
    if (!conn) return ISURUS_H2_PROTOCOL_ERROR;
    if (stream_id == 0U) {
        return isurus_h2_flow_window_update_recv(&conn->proto, NULL, increment);
    }
    isurus_h2_mux_stream_t* ms = isurus_h2_mux_find_stream(conn, stream_id);
    if (!ms) return ISURUS_H2_STREAM_CLOSED;
    return isurus_h2_flow_window_update_recv(&conn->proto, &ms->stream, increment);
}

static inline isurus_h2_error isurus_h2_mux_send_rst_stream(
    isurus_h2_conn_t* conn,
    uint32_t          stream_id,
    isurus_h2_error   err
) {
    if (!conn || stream_id == 0U) return ISURUS_H2_PROTOCOL_ERROR;
    isurus_h2_mux_stream_t* ms = isurus_h2_mux_find_stream(conn, stream_id);
    if (!ms) return ISURUS_H2_STREAM_CLOSED;
    ms->stream.rst_error = err;
    isurus_h2_error rc = isurus_h2_stream_transition(&ms->stream, ISURUS_H2_EV_SEND_RST_STREAM, false);
    isurus_h2_mux_recount_active(conn);
    return rc;
}

static inline isurus_h2_error isurus_h2_mux_send_goaway(
    isurus_h2_conn_t* conn,
    uint32_t          last_stream_id,
    isurus_h2_error   err
) {
    if (!conn) return ISURUS_H2_PROTOCOL_ERROR;
    if (conn->proto.goaway_sent && last_stream_id > conn->proto.last_stream_id) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    conn->proto.goaway_sent = true;
    conn->proto.last_stream_id = last_stream_id & 0x7FFFFFFFU;
    conn->proto.goaway_error = err;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_mux_encode_frame(
    uint8_t        type,
    uint8_t        flags,
    uint32_t       stream_id,
    const uint8_t* payload,
    size_t         payload_len,
    uint8_t*       dst,
    size_t         dst_cap,
    size_t*        out_len
) {
    if (!dst || !out_len || (!payload && payload_len > 0U)) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    if (payload_len > ISURUS_H2_MAX_FRAME_SIZE_LIMIT) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }
    if (dst_cap < ISURUS_H2_FRAME_HDR_LEN + payload_len) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }
    isurus_h2_write_frame_hdr(dst, (uint32_t)payload_len, type, flags, stream_id);
    if (payload_len > 0U) {
        memcpy(dst + ISURUS_H2_FRAME_HDR_LEN, payload, payload_len);
    }
    *out_len = ISURUS_H2_FRAME_HDR_LEN + payload_len;
    return ISURUS_H2_NO_ERROR;
}

static inline uint32_t isurus_h2_mux_read_u24be(const uint8_t* src) {
    return ((uint32_t)src[0] << 16)
         | ((uint32_t)src[1] << 8)
         | (uint32_t)src[2];
}

static inline uint16_t isurus_h2_mux_read_u16be(const uint8_t* src) {
    return (uint16_t)(((uint16_t)src[0] << 8) | (uint16_t)src[1]);
}

static inline isurus_h2_error isurus_h2_mux_apply_settings(
    isurus_h2_conn_t* conn,
    const uint8_t*    payload,
    size_t            payload_len
) {
    if (payload_len % 6U != 0U) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }
    for (size_t off = 0U; off < payload_len; off += 6U) {
        uint16_t id = isurus_h2_mux_read_u16be(payload + off);
        uint32_t val = isurus_h2_read_u32be(payload + off + 2U);
        switch (id) {
        case ISURUS_H2_SETTINGS_HEADER_TABLE_SIZE:
            isurus_hpack_table_set_protocol_max_size(&conn->enc_table, (size_t)val);
            break;
        case ISURUS_H2_SETTINGS_ENABLE_PUSH:
            if (val > 1U) return ISURUS_H2_PROTOCOL_ERROR;
            conn->enable_push = (val == 1U);
            break;
        case ISURUS_H2_SETTINGS_MAX_CONCURRENT_STREAMS:
            conn->peer_max_concurrent_streams = val;
            break;
        case ISURUS_H2_SETTINGS_INITIAL_WINDOW_SIZE: {
            if (val > (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE) {
                return ISURUS_H2_FLOW_CONTROL_ERROR;
            }
            uint32_t old_init = conn->peer_initial_window_size;
            for (size_t i = 0U; i < ISURUS_H2_MUX_MAX_STREAMS; i++) {
                if (conn->streams[i].in_use
                    && isurus_h2_mux_is_active_state(conn->streams[i].stream.state)) {
                    isurus_h2_error werr = isurus_h2_flow_apply_initial_window_size(
                        &conn->streams[i].stream, old_init, val);
                    if (werr != ISURUS_H2_NO_ERROR) return werr;
                }
            }
            conn->peer_initial_window_size = val;
            break;
        }
        case ISURUS_H2_SETTINGS_MAX_FRAME_SIZE:
            if (val < ISURUS_H2_DEFAULT_MAX_FRAME_SIZE || val > ISURUS_H2_MAX_FRAME_SIZE_LIMIT) {
                return ISURUS_H2_PROTOCOL_ERROR;
            }
            conn->peer_max_frame_size = val;
            break;
        case ISURUS_H2_SETTINGS_MAX_HEADER_LIST_SIZE:
            break;
        default:
            /* Unknown setting identifier: ignore per RFC 9113 Section 6.5.2. */
            break;
        }
    }
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_mux_dispatch_frame(
    isurus_h2_conn_t* conn,
    const uint8_t*    buf,
    size_t            buf_len,
    size_t*           out_consumed
) {
    if (!conn || !buf || !out_consumed) return ISURUS_H2_PROTOCOL_ERROR;
    *out_consumed = 0U;
    if (buf_len < ISURUS_H2_FRAME_HDR_LEN) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }

    uint32_t length = isurus_h2_mux_read_u24be(buf);
    uint8_t type = buf[3];
    uint8_t flags = buf[4];
    uint32_t stream_id = isurus_h2_read_u32be(buf + 5U) & 0x7FFFFFFFU;

    if (length > conn->local_max_frame_size) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }
    size_t total = ISURUS_H2_FRAME_HDR_LEN + (size_t)length;
    if (buf_len < total) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }

    const uint8_t* payload = buf + ISURUS_H2_FRAME_HDR_LEN;
    *out_consumed = total;

    switch (type) {
    case ISURUS_H2_FRAME_SETTINGS: {
        if (stream_id != 0U) return ISURUS_H2_PROTOCOL_ERROR;
        bool is_ack = (flags & ISURUS_H2_FLAG_ACK) != 0U;
        if (is_ack) {
            if (length != 0U) return ISURUS_H2_FRAME_SIZE_ERROR;
            conn->settings_ack_pending = false;
        } else {
            isurus_h2_error err = isurus_h2_mux_apply_settings(conn, payload, (size_t)length);
            if (err != ISURUS_H2_NO_ERROR) return err;
            conn->settings_ack_pending = true;
        }
        if (conn->cb.on_settings) conn->cb.on_settings(conn, is_ack, conn->cb.ctx);
        return ISURUS_H2_NO_ERROR;
    }

    case ISURUS_H2_FRAME_PING: {
        if (stream_id != 0U) return ISURUS_H2_PROTOCOL_ERROR;
        if (length != 8U) return ISURUS_H2_FRAME_SIZE_ERROR;
        bool is_ack = (flags & ISURUS_H2_FLAG_ACK) != 0U;
        memcpy(conn->last_ping_opaque, payload, 8U);
        if (!is_ack) {
            conn->ping_ack_pending++;
        }
        if (conn->cb.on_ping) conn->cb.on_ping(conn, payload, is_ack, conn->cb.ctx);
        return ISURUS_H2_NO_ERROR;
    }

    case ISURUS_H2_FRAME_HEADERS: {
        if (stream_id == 0U) return ISURUS_H2_PROTOCOL_ERROR;
        bool end_stream = (flags & ISURUS_H2_FLAG_END_STREAM) != 0U;
        bool padded = (flags & ISURUS_H2_FLAG_PADDED) != 0U;
        bool priority = (flags & ISURUS_H2_FLAG_PRIORITY) != 0U;

        const uint8_t* hptr = payload;
        size_t hlen = (size_t)length;
        size_t pad_len = 0U;
        if (padded) {
            if (hlen < 1U) return ISURUS_H2_PROTOCOL_ERROR;
            pad_len = (size_t)hptr[0];
            hptr++;
            hlen--;
        }
        if (priority) {
            if (hlen < 5U) return ISURUS_H2_PROTOCOL_ERROR;
            hptr += 5U;
            hlen -= 5U;
        }
        if (pad_len > hlen) return ISURUS_H2_PROTOCOL_ERROR;
        hlen -= pad_len;

        isurus_h2_mux_stream_t* ms = isurus_h2_mux_find_stream(conn, stream_id);
        if (!ms) {
            /* If we already sent GOAWAY, ignore new peer streams above last_stream_id. */
            if (conn->proto.goaway_sent && stream_id > conn->proto.last_stream_id) {
                return ISURUS_H2_NO_ERROR;
            }
            if (stream_id <= conn->last_remote_stream_id) {
                return ISURUS_H2_PROTOCOL_ERROR;
            }
            if (conn->active_stream_count >= (size_t)conn->local_max_concurrent_streams) {
                return ISURUS_H2_REFUSED_STREAM;
            }
            ms = isurus_h2_mux_alloc_stream(conn, stream_id);
            if (!ms) return ISURUS_H2_REFUSED_STREAM;
            conn->last_remote_stream_id = stream_id;
        }

        isurus_h2_error st_err = isurus_h2_stream_transition(
            &ms->stream, ISURUS_H2_EV_RECV_HEADERS, end_stream);
        if (st_err != ISURUS_H2_NO_ERROR) return st_err;
        ms->headers_received = true;
        if (end_stream) ms->end_stream_received = true;
        isurus_h2_mux_recount_active(conn);
        if (conn->cb.on_headers) {
            conn->cb.on_headers(conn, stream_id, hptr, hlen, end_stream, conn->cb.ctx);
        }
        return ISURUS_H2_NO_ERROR;
    }

    case ISURUS_H2_FRAME_DATA: {
        if (stream_id == 0U) return ISURUS_H2_PROTOCOL_ERROR;
        bool end_stream = (flags & ISURUS_H2_FLAG_END_STREAM) != 0U;
        bool padded = (flags & ISURUS_H2_FLAG_PADDED) != 0U;

        const uint8_t* dptr = payload;
        size_t dlen = (size_t)length;
        size_t pad_len = 0U;
        if (padded) {
            if (dlen < 1U) return ISURUS_H2_PROTOCOL_ERROR;
            pad_len = (size_t)dptr[0];
            dptr++;
            dlen--;
        }
        if (pad_len > dlen) return ISURUS_H2_PROTOCOL_ERROR;
        dlen -= pad_len;

        isurus_h2_mux_stream_t* ms = isurus_h2_mux_find_stream(conn, stream_id);
        if (!ms) {
            if (conn->proto.goaway_sent && stream_id > conn->proto.last_stream_id) {
                return ISURUS_H2_NO_ERROR;
            }
            return (stream_id <= conn->last_remote_stream_id)
                ? ISURUS_H2_STREAM_CLOSED
                : ISURUS_H2_PROTOCOL_ERROR;
        }

        /* Enforce connection + per-stream receive flow control on the full
         * frame payload length (RFC 9113 Section 6.9.1: padding counts). */
        if (length > 0U) {
            isurus_h2_error fce = isurus_h2_flow_consume_recv(&conn->proto, &ms->stream, length);
            if (fce != ISURUS_H2_NO_ERROR) return fce;
        }

        isurus_h2_error st_err = isurus_h2_stream_transition(
            &ms->stream, ISURUS_H2_EV_RECV_DATA, end_stream);
        if (st_err != ISURUS_H2_NO_ERROR) return st_err;
        ms->bytes_received += (uint32_t)dlen;
        if (end_stream) ms->end_stream_received = true;
        isurus_h2_mux_recount_active(conn);
        if (conn->cb.on_data) {
            conn->cb.on_data(conn, stream_id, dptr, dlen, end_stream, conn->cb.ctx);
        }
        return ISURUS_H2_NO_ERROR;
    }

    case ISURUS_H2_FRAME_WINDOW_UPDATE: {
        uint32_t inc = 0U;
        isurus_h2_error perr = isurus_h2_parse_window_update(payload, (size_t)length, &inc);
        if (perr != ISURUS_H2_NO_ERROR) return perr;
        isurus_h2_mux_stream_t* ms = NULL;
        if (stream_id != 0U) {
            ms = isurus_h2_mux_find_stream(conn, stream_id);
            if (!ms) {
                /* Window update for an idle stream is PROTOCOL_ERROR; closed stream is ignored. */
                if (stream_id > conn->last_remote_stream_id && stream_id > conn->last_local_stream_id) {
                    return ISURUS_H2_PROTOCOL_ERROR;
                }
                return ISURUS_H2_NO_ERROR;
            }
        }
        isurus_h2_error werr = isurus_h2_flow_window_update_send(
            &conn->proto, ms ? &ms->stream : NULL, inc);
        if (werr != ISURUS_H2_NO_ERROR) return werr;
        if (conn->cb.on_window_update) {
            conn->cb.on_window_update(conn, stream_id, inc, conn->cb.ctx);
        }
        return ISURUS_H2_NO_ERROR;
    }

    case ISURUS_H2_FRAME_RST_STREAM: {
        if (stream_id == 0U) return ISURUS_H2_PROTOCOL_ERROR;
        isurus_h2_error rst_err = ISURUS_H2_NO_ERROR;
        isurus_h2_error perr = isurus_h2_parse_rst_stream(payload, (size_t)length, &rst_err);
        if (perr != ISURUS_H2_NO_ERROR) return perr;
        isurus_h2_mux_stream_t* ms = isurus_h2_mux_find_stream(conn, stream_id);
        if (!ms) {
            if (stream_id > conn->last_remote_stream_id && stream_id > conn->last_local_stream_id) {
                return ISURUS_H2_PROTOCOL_ERROR;
            }
            return ISURUS_H2_NO_ERROR;
        }
        ms->stream.rst_error = rst_err;
        isurus_h2_error st_err = isurus_h2_stream_transition(
            &ms->stream, ISURUS_H2_EV_RECV_RST_STREAM, false);
        if (st_err != ISURUS_H2_NO_ERROR) return st_err;
        isurus_h2_mux_recount_active(conn);
        if (conn->cb.on_rst_stream) {
            conn->cb.on_rst_stream(conn, stream_id, rst_err, conn->cb.ctx);
        }
        return ISURUS_H2_NO_ERROR;
    }

    case ISURUS_H2_FRAME_GOAWAY: {
        if (stream_id != 0U) return ISURUS_H2_PROTOCOL_ERROR;
        uint32_t last_sid = 0U;
        isurus_h2_error ga_err = ISURUS_H2_NO_ERROR;
        isurus_h2_error perr = isurus_h2_parse_goaway(payload, (size_t)length, &last_sid, &ga_err);
        if (perr != ISURUS_H2_NO_ERROR) return perr;
        conn->goaway_received = true;
        conn->goaway_recv_last_stream_id = last_sid;
        conn->goaway_recv_error = ga_err;
        /* Close locally initiated streams whose ID exceeds last_stream_id. */
        bool client_role = (conn->role == ISURUS_H2_ROLE_CLIENT);
        for (size_t i = 0U; i < ISURUS_H2_MUX_MAX_STREAMS; i++) {
            if (!conn->streams[i].in_use) continue;
            uint32_t sid = conn->streams[i].stream.id;
            bool is_local = client_role ? ((sid & 1U) == 1U) : ((sid & 1U) == 0U);
            if (is_local && sid > last_sid && conn->streams[i].stream.state != ISURUS_H2_STATE_CLOSED) {
                conn->streams[i].stream.state = ISURUS_H2_STATE_CLOSED;
                conn->streams[i].stream.rst_error = ga_err;
            }
        }
        isurus_h2_mux_recount_active(conn);
        if (conn->cb.on_goaway) {
            const uint8_t* dbg = (length > 8U) ? (payload + 8U) : NULL;
            size_t dbg_len = (length > 8U) ? ((size_t)length - 8U) : 0U;
            conn->cb.on_goaway(conn, last_sid, ga_err, dbg, dbg_len, conn->cb.ctx);
        }
        return ISURUS_H2_NO_ERROR;
    }

    case ISURUS_H2_FRAME_PRIORITY: {
        if (stream_id == 0U) return ISURUS_H2_PROTOCOL_ERROR;
        if (length != 5U) return ISURUS_H2_FRAME_SIZE_ERROR;
        return ISURUS_H2_NO_ERROR;
    }

    default:
        /* RFC 9113 Section 4.1: unknown frame types MUST be ignored. */
        return ISURUS_H2_NO_ERROR;
    }
}

static inline isurus_h2_error isurus_h2_mux_dispatch_buffer(
    isurus_h2_conn_t* conn,
    const uint8_t*    buf,
    size_t            buf_len,
    size_t*           out_consumed
) {
    if (!conn || !out_consumed || (!buf && buf_len > 0U)) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    size_t pos = 0U;
    while (pos < buf_len) {
        size_t consumed = 0U;
        isurus_h2_error err = isurus_h2_mux_dispatch_frame(
            conn, buf + pos, buf_len - pos, &consumed);
        if (err != ISURUS_H2_NO_ERROR) {
            *out_consumed = pos;
            return err;
        }
        if (consumed == 0U) break;
        pos += consumed;
    }
    *out_consumed = pos;
    return ISURUS_H2_NO_ERROR;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_H2_MUX_H */
