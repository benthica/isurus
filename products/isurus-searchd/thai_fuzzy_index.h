/* thai_fuzzy_index.h — UTF-8 Thai/CJK Segmenter, Damerau-Levenshtein Fuzzy
 * Matching, Faceted Aggregations & CRC32-Checked On-Disk Snapshot Persistence
 * for isurus-searchd.
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, NO -lm required.
 */

#ifndef ISURUS_SEARCHD_THAI_FUZZY_INDEX_H
#define ISURUS_SEARCHD_THAI_FUZZY_INDEX_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "isurus_bm25_search.h"

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --- Constants --- */
#define ISURUS_TFI_MAX_FUZZY_LEN     64u
#define ISURUS_TFI_MAX_FACET_VAL     128u
#define ISURUS_TFI_MAX_FACET_BUCKETS 64u
#define ISURUS_TFI_MAX_SNAPSHOT_DOC  (1024u * 1024u)
#define ISURUS_TFI_MAX_SNAPSHOT_SIZE (256u * 1024u * 1024u)
#define ISURUS_TFI_SNAP_FILENAME     "searchd.snap"
#define ISURUS_TFI_SNAP_TMP_FILENAME "searchd.snap.tmp"
#define ISURUS_TFI_SNAP_MAGIC        "ISRDSNP1"
#define ISURUS_TFI_SNAP_VERSION      1u
#define ISURUS_TFI_SNAP_HEADER_SIZE  32u

/* --- Status codes --- */
#define ISURUS_TFI_OK          0
#define ISURUS_TFI_ERR_ARG    (-1)
#define ISURUS_TFI_ERR_NOMEM  (-2)
#define ISURUS_TFI_ERR_IO     (-3)
#define ISURUS_TFI_ERR_CORRUPT (-4)
#define ISURUS_TFI_ERR_FORMAT (-5)
#define ISURUS_TFI_ERR_NOENT  (-6)

/* --- Facet aggregation types --- */
typedef struct {
    char   value[ISURUS_TFI_MAX_FACET_VAL];
    size_t count;
} isurus_tfi_facet_bucket_t;

typedef struct {
    char                      field[32];
    isurus_tfi_facet_bucket_t buckets[ISURUS_TFI_MAX_FACET_BUCKETS];
    size_t                    len;
} isurus_tfi_facet_group_t;

/* ============================================================================
 * 1. IEEE 802.3 CRC32 (pure C99, zero external deps)
 * ============================================================================ */
static inline uint32_t isurus_tfi_crc32_update(uint32_t crc, const unsigned char* data, size_t len) {
    size_t i;
    int bit;
    for (i = 0u; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (bit = 0; bit < 8; bit++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
}

static inline uint32_t isurus_tfi_crc32(const void* data, size_t len) {
    if (!data && len > 0u) return 0u;
    return ~isurus_tfi_crc32_update(0xFFFFFFFFu, (const unsigned char*)data, len);
}

/* ============================================================================
 * 2. Real UTF-8 Codepoint Decoder & Character Classifiers
 * ============================================================================ */
static inline uint32_t isurus_tfi_utf8_decode(
    const char* s,
    size_t len,
    size_t pos,
    size_t* out_step
) {
    const unsigned char* p;
    unsigned char b0;
    size_t rem;

    if (!s || pos >= len) {
        if (out_step) *out_step = 0u;
        return 0u;
    }
    p = (const unsigned char*)(s + pos);
    rem = len - pos;
    b0 = p[0];

    if (b0 < 0x80u) {
        if (out_step) *out_step = 1u;
        return (uint32_t)b0;
    }
    if ((b0 & 0xE0u) == 0xC0u && rem >= 2u) {
        unsigned char b1 = p[1];
        if ((b1 & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
            if (cp >= 0x80u) {
                if (out_step) *out_step = 2u;
                return cp;
            }
        }
    } else if ((b0 & 0xF0u) == 0xE0u && rem >= 3u) {
        unsigned char b1 = p[1];
        unsigned char b2 = p[2];
        if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                          ((uint32_t)(b1 & 0x3Fu) << 6) |
                          (uint32_t)(b2 & 0x3Fu);
            if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                if (out_step) *out_step = 3u;
                return cp;
            }
        }
    } else if ((b0 & 0xF8u) == 0xF0u && rem >= 4u) {
        unsigned char b1 = p[1];
        unsigned char b2 = p[2];
        unsigned char b3 = p[3];
        if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(b0 & 0x07u) << 18) |
                          ((uint32_t)(b1 & 0x3Fu) << 12) |
                          ((uint32_t)(b2 & 0x3Fu) << 6) |
                          (uint32_t)(b3 & 0x3Fu);
            if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                if (out_step) *out_step = 4u;
                return cp;
            }
        }
    }

    if (out_step) *out_step = 1u;
    return 0xFFFDu; /* Replacement character for malformed byte */
}

static inline size_t isurus_tfi_utf8_strlen(const char* s, size_t byte_len) {
    size_t pos = 0u, count = 0u;
    while (pos < byte_len) {
        size_t step = 0u;
        (void)isurus_tfi_utf8_decode(s, byte_len, pos, &step);
        if (step == 0u) break;
        pos += step;
        count++;
    }
    return count;
}

static inline bool isurus_tfi_is_ascii_alnum(uint32_t cp) {
    return (cp >= '0' && cp <= '9') ||
           (cp >= 'A' && cp <= 'Z') ||
           (cp >= 'a' && cp <= 'z');
}

static inline bool isurus_tfi_is_thai(uint32_t cp) {
    return (cp >= 0x0E01u && cp <= 0x0E5Bu);
}

static inline bool isurus_tfi_is_thai_combining(uint32_t cp) {
    return (cp == 0x0E31u) ||
           (cp >= 0x0E34u && cp <= 0x0E3Au) ||
           (cp >= 0x0E47u && cp <= 0x0E4Eu);
}

static inline bool isurus_tfi_is_cjk(uint32_t cp) {
    return (cp >= 0x4E00u && cp <= 0x9FFFu) || /* CJK Unified Ideographs */
           (cp >= 0x3400u && cp <= 0x4DBFu) || /* CJK Unified Ext A */
           (cp >= 0x3040u && cp <= 0x309Fu) || /* Hiragana */
           (cp >= 0x30A0u && cp <= 0x30FFu) || /* Katakana */
           (cp >= 0xAC00u && cp <= 0xD7AFu) || /* Hangul Syllables */
           (cp >= 0xF900u && cp <= 0xFAFFu);   /* CJK Compatibility Ideographs */
}

/* ============================================================================
 * 3. Embedded Compact Thai Dictionary + Maximal-Matching Segmenter
 *
 * Covers common commerce, food/drink, coffee, places, Thailand geography,
 * tech/software, and natural search-query words.
 * ============================================================================ */
static inline const char* const* isurus_tfi_thai_dict(size_t* out_count) {
    static const char* const k_thai_dict[] = {
        /* Coffee, drinks & cafe */
        "กาแฟ", "ดริป", "เอสเพรสโซ", "ลาเต้", "คาปูชิโน", "อเมริกาโน",
        "มัทฉะ", "ชาเขียว", "ชาไทย", "ชานม", "โกโก้", "นมสด", "น้ำผลไม้",
        "น้ำเปล่า", "เครื่องดื่ม", "คั่ว", "เมล็ด", "บาร์", "คาเฟ่", "เย็น",
        "ร้อน", "ปั่น", "หวาน", "ไม่หวาน", "น้ำแข็ง",
        /* Food & dining */
        "ร้านอาหาร", "อาหาร", "ร้าน", "ก๋วยเตี๋ยว", "ราเมน", "ข้าว", "ข้าวผัด",
        "ข้าวมันไก่", "ผัดไทย", "ส้มตำ", "ต้มยำ", "แกงเขียวหวาน", "ชาบู",
        "หมูกระทะ", "ปิ้งย่าง", "ซีฟู้ด", "ซูชิ", "ขนม", "เบเกอรี่", "เค้ก",
        "ครัวซองต์", "ของหวาน", "ไอศกรีม", "มื้อเช้า", "มื้อเที่ยง", "มื้อเย็น",
        "อร่อย", "เด็ด", "สด", "ใหม่", "โฮมเมด", "ออร์แกนิก", "มังสวิรัติ",
        "เจ", "ฮาลาล", "เป็ด", "หมู", "ไก่", "เนื้อ", "ปลา", "กุ้ง", "ไข่",
        /* Places & Thailand geography */
        "ใกล้ฉัน", "ใกล้", "ฉัน", "ที่ไหน", "แนะนำ", "ยอดนิยม", "เปิด", "ปิด",
        "กรุงเทพ", "กทม", "เชียงใหม่", "เชียงราย", "ภูเก็ต", "พัทยา", "ขอนแก่น",
        "หาดใหญ่", "หัวหิน", "กระบี่", "สมุย", "นครราชสีมา", "โคราช", "อยุธยา",
        "อารีย์", "สุขุมวิท", "สยาม", "สีลม", "สาทร", "จตุจักร", "หลักสี่",
        "บางนา", "ลาดพร้าว", "ทองหล่อ", "เอกมัย", "รัชดา", "ปทุมวัน", "พญาไท",
        "สวนลุม", "สวนสาธารณะ", "ตลาด", "ห้าง", "โรงแรม", "ที่พัก", "รีสอร์ท",
        "สนามบิน", "รถไฟฟ้า", "สถานี", "ถนน", "ซอย", "เมือง", "จังหวัด", "ประเทศ",
        "ไทย", "ญี่ปุ่น", "เกาหลี", "โตเกียว", "ชิบูย่า",
        /* Commerce & shopping */
        "ซื้อ", "ขาย", "ราคา", "ถูก", "แพง", "โปรโมชัน", "ส่วนลด", "ลดราคา",
        "ส่งฟรี", "จัดส่ง", "ด่วน", "สินค้า", "บริการ", "รีวิว", "คะแนน", "อันดับ",
        "เปิดตลอด", "ชั่วโมง", "วันนี้", "พรุ่งนี้", "สาขา", "สั่ง", "จอง", "ชำระ",
        "บัตร", "เงินสด", "คุณภาพ", "ดี", "พิเศษ", "พรีเมียม", "ชุด", "แก้ว", "ขวด",
        /* Tech, workspace & general */
        "ทำงาน", "เงียบ", "สงบ", "ปลั๊กไฟ", "อินเทอร์เน็ต", "ไวไฟ", "ห้องประชุม",
        "หนังสือ", "ร้านหนังสือ", "ห้องสมุด", "ฟิตเนส", "วิ่ง", "ออกกำลังกาย",
        "โยคะ", "สปา", "นวด", "คลินิก", "โรงพยาบาล", "ร้านยา", "ธนาคาร",
        "ระบบ", "ค้นหา", "ข้อมูล", "เร็ว", "ปลอดภัย", "แผนที่", "ตำแหน่ง",
        "แอป", "เว็บไซต์", "ออนไลน์", "ออฟไลน์", "ซอฟต์แวร์", "เซิร์ฟเวอร์",
        /* Common connectors / verbs */
        "และ", "หรือ", "กับ", "ใน", "ที่", "ของ", "มี", "ไม่มี", "ไป", "มา",
        "อยู่", "เป็น", "ได้", "ให้", "ใช้", "ทำ", "ชอบ", "อยาก", "หา", "ดู",
        "มาก", "น้อย", "ทุก", "แห่ง", "แบบ", "สไตล์", "บ้าน", "สวน", "น้ำ", "ป่า"
    };
    if (out_count) *out_count = sizeof(k_thai_dict) / sizeof(k_thai_dict[0]);
    return k_thai_dict;
}

static inline size_t isurus_tfi_thai_dict_match_at(const char* s, size_t len, size_t pos) {
    size_t dict_n = 0u, i;
    const char* const* dict = isurus_tfi_thai_dict(&dict_n);
    size_t best_len = 0u;
    size_t rem = len - pos;

    for (i = 0u; i < dict_n; i++) {
        size_t wlen = strlen(dict[i]);
        if (wlen > best_len && wlen <= rem && memcmp(s + pos, dict[i], wlen) == 0) {
            best_len = wlen;
        }
    }
    return best_len;
}

/* Advance by one Thai grapheme cluster (base char + attached combining marks). */
static inline size_t isurus_tfi_thai_next_cluster(const char* s, size_t len, size_t pos) {
    size_t p = pos;
    size_t step = 0u;
    uint32_t cp;

    if (p >= len) return p;
    cp = isurus_tfi_utf8_decode(s, len, p, &step);
    if (step == 0u || !isurus_tfi_is_thai(cp)) return p;
    p += step;

    while (p < len) {
        size_t cstep = 0u;
        uint32_t ccp = isurus_tfi_utf8_decode(s, len, p, &cstep);
        if (cstep == 0u || !isurus_tfi_is_thai_combining(ccp)) break;
        p += cstep;
    }
    return p;
}

/* Dynamic byte-string accumulator used during tokenization. */
typedef struct {
    char*  data;
    size_t len;
    size_t cap;
    bool   oom;
} isurus_tfi_strbuf_t;

static inline void isurus_tfi_sb_push_tok(isurus_tfi_strbuf_t* sb, const char* tok, size_t tok_len) {
    size_t need;
    if (!sb || sb->oom || !tok || tok_len == 0u) return;
    need = sb->len + (sb->len > 0u ? 1u : 0u) + tok_len + 1u;
    if (need > sb->cap) {
        size_t new_cap = sb->cap == 0u ? 128u : sb->cap * 2u;
        char* grown;
        while (new_cap < need) new_cap *= 2u;
        grown = (char*)realloc(sb->data, new_cap);
        if (!grown) {
            sb->oom = true;
            return;
        }
        sb->data = grown;
        sb->cap = new_cap;
    }
    if (sb->len > 0u) sb->data[sb->len++] = ' ';
    memcpy(sb->data + sb->len, tok, tok_len);
    sb->len += tok_len;
    sb->data[sb->len] = '\0';
}

static inline void isurus_tfi_sb_push_tok_lower(
    isurus_tfi_strbuf_t* sb,
    const char* tok,
    size_t tok_len,
    bool trailing_star
) {
    size_t i, need;
    if (!sb || sb->oom || !tok || tok_len == 0u) return;
    need = sb->len + (sb->len > 0u ? 1u : 0u) + tok_len + (trailing_star ? 1u : 0u) + 1u;
    if (need > sb->cap) {
        size_t new_cap = sb->cap == 0u ? 128u : sb->cap * 2u;
        char* grown;
        while (new_cap < need) new_cap *= 2u;
        grown = (char*)realloc(sb->data, new_cap);
        if (!grown) {
            sb->oom = true;
            return;
        }
        sb->data = grown;
        sb->cap = new_cap;
    }
    if (sb->len > 0u) sb->data[sb->len++] = ' ';
    for (i = 0u; i < tok_len; i++) {
        unsigned char c = (unsigned char)tok[i];
        sb->data[sb->len++] = (char)((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c);
    }
    if (trailing_star) sb->data[sb->len++] = '*';
    sb->data[sb->len] = '\0';
}

static inline void isurus_tfi_sb_free(isurus_tfi_strbuf_t* sb) {
    if (!sb) return;
    free(sb->data);
    sb->data = NULL;
    sb->len = 0u;
    sb->cap = 0u;
    sb->oom = false;
}

/* Segment a contiguous Thai span [start, end) using maximal matching with
 * cluster-bigram fallback for out-of-vocabulary Thai substrings.
 */
static inline void isurus_tfi_segment_thai_span(
    const char* s,
    size_t start,
    size_t end,
    isurus_tfi_strbuf_t* sb
) {
    size_t pos = start;
    while (pos < end && !sb->oom) {
        size_t mlen = isurus_tfi_thai_dict_match_at(s, end, pos);
        if (mlen > 0u) {
            isurus_tfi_sb_push_tok(sb, s + pos, mlen);
            pos += mlen;
        } else {
            /* OOV fallback: advance across contiguous unknown clusters,
             * emitting overlapping 2-cluster bigrams (or single cluster if 1). */
            size_t oov_start = pos;
            size_t clusters[128];
            size_t nc = 0u;
            while (pos < end && nc < 127u) {
                if (pos > oov_start && isurus_tfi_thai_dict_match_at(s, end, pos) > 0u) {
                    break;
                }
                clusters[nc++] = pos;
                {
                    size_t next = isurus_tfi_thai_next_cluster(s, end, pos);
                    if (next <= pos) {
                        size_t step = 0u;
                        (void)isurus_tfi_utf8_decode(s, end, pos, &step);
                        pos += (step > 0u) ? step : 1u;
                    } else {
                        pos = next;
                    }
                }
            }
            clusters[nc] = pos;
            if (nc == 1u) {
                isurus_tfi_sb_push_tok(sb, s + clusters[0], clusters[1] - clusters[0]);
            } else {
                size_t k;
                for (k = 0u; k + 1u < nc; k++) {
                    isurus_tfi_sb_push_tok(sb, s + clusters[k], clusters[k + 2u] - clusters[k]);
                }
            }
        }
    }
}

/* Tokenize a contiguous CJK span [start, end) into overlapping codepoint bigrams. */
static inline void isurus_tfi_segment_cjk_span(
    const char* s,
    size_t start,
    size_t end,
    isurus_tfi_strbuf_t* sb
) {
    size_t pos = start;
    size_t prev_pos = start;
    size_t prev_step = 0u;
    size_t count = 0u;

    while (pos < end && !sb->oom) {
        size_t step = 0u;
        (void)isurus_tfi_utf8_decode(s, end, pos, &step);
        if (step == 0u) break;
        if (count > 0u) {
            isurus_tfi_sb_push_tok(sb, s + prev_pos, (pos + step) - prev_pos);
        }
        prev_pos = pos;
        prev_step = step;
        pos += step;
        count++;
    }
    if (count == 1u && prev_step > 0u) {
        isurus_tfi_sb_push_tok(sb, s + prev_pos, prev_step);
    }
}

/* Convert UTF-8 text (mixed English, Thai, CJK) into a newly allocated
 * space-separated normalized token string suitable for isurus_bm25_*.
 * Caller must free() the returned string.
 */
static inline char* isurus_tfi_tokenize_alloc(const char* text, size_t len, bool allow_prefix) {
    isurus_tfi_strbuf_t sb;
    size_t pos = 0u;

    memset(&sb, 0, sizeof(sb));
    if (!text || len == 0u) {
        char* empty = (char*)calloc(1u, 1u);
        return empty;
    }

    while (pos < len && !sb.oom) {
        size_t step = 0u;
        uint32_t cp = isurus_tfi_utf8_decode(text, len, pos, &step);
        if (step == 0u) break;

        if (isurus_tfi_is_ascii_alnum(cp)) {
            size_t start = pos;
            bool star = false;
            pos += step;
            while (pos < len) {
                size_t nstep = 0u;
                uint32_t ncp = isurus_tfi_utf8_decode(text, len, pos, &nstep);
                if (nstep == 0u || !isurus_tfi_is_ascii_alnum(ncp)) break;
                pos += nstep;
            }
            if (allow_prefix && pos < len && text[pos] == '*') {
                star = true;
                pos++;
            }
            isurus_tfi_sb_push_tok_lower(&sb, text + start, pos - start - (star ? 1u : 0u), star);
        } else if (isurus_tfi_is_thai(cp)) {
            size_t start = pos;
            pos += step;
            while (pos < len) {
                size_t nstep = 0u;
                uint32_t ncp = isurus_tfi_utf8_decode(text, len, pos, &nstep);
                if (nstep == 0u || !isurus_tfi_is_thai(ncp)) break;
                pos += nstep;
            }
            isurus_tfi_segment_thai_span(text, start, pos, &sb);
        } else if (isurus_tfi_is_cjk(cp)) {
            size_t start = pos;
            pos += step;
            while (pos < len) {
                size_t nstep = 0u;
                uint32_t ncp = isurus_tfi_utf8_decode(text, len, pos, &nstep);
                if (nstep == 0u || !isurus_tfi_is_cjk(ncp)) break;
                pos += nstep;
            }
            isurus_tfi_segment_cjk_span(text, start, pos, &sb);
        } else {
            pos += step;
        }
    }

    if (sb.oom) {
        isurus_tfi_sb_free(&sb);
        return NULL;
    }
    if (!sb.data) {
        sb.data = (char*)calloc(1u, 1u);
    }
    return sb.data;
}

/* ============================================================================
 * 4. Damerau-Levenshtein Fuzzy/Typo Matching (Optimal String Alignment)
 *    Operates on decoded UTF-8 codepoints; zero heap allocation.
 * ============================================================================ */
static inline int isurus_tfi_max_edit_dist(size_t cp_len) {
    if (cp_len <= 2u) return 0;
    if (cp_len <= 5u) return 1;
    return 2;
}

static inline double isurus_tfi_fuzzy_decay(int dist) {
    if (dist <= 0) return 1.0;
    if (dist == 1) return 0.75;
    if (dist == 2) return 0.50;
    return 0.25;
}

static inline int isurus_tfi_damerau_levenshtein(
    const char* a,
    size_t a_bytes,
    const char* b,
    size_t b_bytes,
    int max_dist
) {
    uint32_t ca[ISURUS_TFI_MAX_FUZZY_LEN];
    uint32_t cb[ISURUS_TFI_MAX_FUZZY_LEN];
    int prev2[ISURUS_TFI_MAX_FUZZY_LEN + 1u];
    int prev1[ISURUS_TFI_MAX_FUZZY_LEN + 1u];
    int curr[ISURUS_TFI_MAX_FUZZY_LEN + 1u];
    size_t la = 0u, lb = 0u, pos, i, j;

    if (!a || !b) return max_dist + 1;

    pos = 0u;
    while (pos < a_bytes && la < ISURUS_TFI_MAX_FUZZY_LEN) {
        size_t step = 0u;
        uint32_t cp = isurus_tfi_utf8_decode(a, a_bytes, pos, &step);
        if (step == 0u) break;
        if (cp >= 'A' && cp <= 'Z') cp += ('a' - 'A');
        ca[la++] = cp;
        pos += step;
    }
    if (pos < a_bytes) return max_dist + 1;

    pos = 0u;
    while (pos < b_bytes && lb < ISURUS_TFI_MAX_FUZZY_LEN) {
        size_t step = 0u;
        uint32_t cp = isurus_tfi_utf8_decode(b, b_bytes, pos, &step);
        if (step == 0u) break;
        if (cp >= 'A' && cp <= 'Z') cp += ('a' - 'A');
        cb[lb++] = cp;
        pos += step;
    }
    if (pos < b_bytes) return max_dist + 1;

    if (la > lb && (la - lb) > (size_t)max_dist) return max_dist + 1;
    if (lb > la && (lb - la) > (size_t)max_dist) return max_dist + 1;

    for (j = 0u; j <= lb; j++) {
        prev1[j] = (int)j;
        prev2[j] = max_dist + 2;
    }

    for (i = 1u; i <= la; i++) {
        int row_min = (int)i;
        curr[0] = (int)i;
        for (j = 1u; j <= lb; j++) {
            int cost = (ca[i - 1u] == cb[j - 1u]) ? 0 : 1;
            int del = prev1[j] + 1;
            int ins = curr[j - 1u] + 1;
            int sub = prev1[j - 1u] + cost;
            int best = del < ins ? del : ins;
            if (sub < best) best = sub;
            if (i > 1u && j > 1u &&
                ca[i - 1u] == cb[j - 2u] &&
                ca[i - 2u] == cb[j - 1u]) {
                int trans = prev2[j - 2u] + 1;
                if (trans < best) best = trans;
            }
            curr[j] = best;
            if (best < row_min) row_min = best;
        }
        if (row_min > max_dist) {
            return max_dist + 1;
        }
        memcpy(prev2, prev1, (lb + 1u) * sizeof(int));
        memcpy(prev1, curr, (lb + 1u) * sizeof(int));
    }

    return prev1[lb];
}

/* Score a single BM25 term into accumulator arrays with a multiplicative weight
 * (e.g., 1.0 for exact match, 0.75 for edit distance 1, 0.50 for edit distance 2).
 */
static inline void isurus_tfi_score_term_weighted(
    const isurus_bm25_index_t* idx,
    size_t term_id,
    size_t q_idx,
    double weight,
    double* scores,
    size_t* last_q,
    uint32_t* match_count
) {
    const isurus_bm25_term_t* t = &idx->terms[term_id];
    double idf;
    size_t p_idx;

    if (t->df == 0u || idx->doc_count == 0u || weight <= 0.0) return;
    idf = isurus_bm25_idf(idx->doc_count, t->df);

    for (p_idx = 0u; p_idx < t->postings_len; p_idx++) {
        const isurus_bm25_posting_t* p = &t->postings[p_idx];
        const isurus_bm25_doc_t* d = &idx->docs[p->doc_slot];
        double tf, dl, denom, term_score;

        if (!d->active || d->gen != p->doc_gen) continue;

        tf = (double)p->tf;
        dl = (double)d->length;
        if (idx->avgdl > 0.0) {
            denom = tf + idx->k1 * (1.0 - idx->b + idx->b * (dl / idx->avgdl));
        } else {
            denom = tf + idx->k1;
        }
        term_score = (denom > 0.0) ? (idf * (tf * (idx->k1 + 1.0)) / denom) : 0.0;
        scores[p->doc_slot] += term_score * weight;

        if (last_q[p->doc_slot] != q_idx + 1u) {
            last_q[p->doc_slot] = q_idx + 1u;
            match_count[p->doc_slot]++;
        }
    }
}

/* Fuzzy-aware BM25 search over pre-tokenized query string. */
static inline int isurus_tfi_bm25_search_fuzzy(
    const isurus_bm25_index_t* idx,
    const char* query,
    isurus_bm25_mode_t mode,
    bool fuzzy,
    isurus_bm25_result_t* out_results,
    size_t max_results,
    size_t* out_total_matches
) {
    isurus_bm25_qterm_t* qterms = NULL;
    size_t qlen = 0u, qcap = 0u;
    size_t pos = 0u, query_len;
    double* scores = NULL;
    size_t* last_q = NULL;
    uint32_t* match_count = NULL;
    isurus_bm25_result_t* all_hits = NULL;
    size_t hits_len = 0u;
    size_t i, j, to_copy;

    if (out_total_matches) *out_total_matches = 0u;
    if (!idx || !query) return ISURUS_BM25_ERR_ARG;
    if (max_results > 0u && !out_results) return ISURUS_BM25_ERR_ARG;
    if (idx->doc_count == 0u || idx->docs_len == 0u) return 0;

    query_len = strlen(query);
    while (pos < query_len) {
        char* tok = NULL;
        size_t tok_len = 0u;
        bool is_prefix = false;
        bool dup = false;

        if (!isurus_bm25_next_token(query, query_len, &pos, true, &tok, &tok_len, &is_prefix)) {
            if (tok) free(tok);
            break;
        }
        for (i = 0u; i < qlen; i++) {
            if (qterms[i].is_prefix == is_prefix &&
                qterms[i].len == tok_len &&
                memcmp(qterms[i].tok, tok, tok_len) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) {
            free(tok);
            continue;
        }
        if (qlen == qcap) {
            size_t new_cap = qcap == 0u ? 8u : qcap * 2u;
            isurus_bm25_qterm_t* arr = (isurus_bm25_qterm_t*)realloc(qterms, new_cap * sizeof(isurus_bm25_qterm_t));
            if (!arr) {
                free(tok);
                for (i = 0u; i < qlen; i++) free(qterms[i].tok);
                free(qterms);
                return ISURUS_BM25_ERR_NOMEM;
            }
            qterms = arr;
            qcap = new_cap;
        }
        qterms[qlen].tok = tok;
        qterms[qlen].len = tok_len;
        qterms[qlen].is_prefix = is_prefix;
        qlen++;
    }

    if (qlen == 0u) {
        free(qterms);
        return 0;
    }

    scores = (double*)calloc(idx->docs_len, sizeof(double));
    last_q = (size_t*)calloc(idx->docs_len, sizeof(size_t));
    match_count = (uint32_t*)calloc(idx->docs_len, sizeof(uint32_t));
    if (!scores || !last_q || !match_count) {
        free(scores);
        free(last_q);
        free(match_count);
        for (i = 0u; i < qlen; i++) free(qterms[i].tok);
        free(qterms);
        return ISURUS_BM25_ERR_NOMEM;
    }

    for (i = 0u; i < qlen; i++) {
        if (qterms[i].is_prefix) {
            for (j = 0u; j < idx->terms_len; j++) {
                const isurus_bm25_term_t* t = &idx->terms[j];
                if (t->df > 0u &&
                    t->term_len >= qterms[i].len &&
                    memcmp(t->term, qterms[i].tok, qterms[i].len) == 0) {
                    isurus_tfi_score_term_weighted(idx, j, i, 1.0, scores, last_q, match_count);
                }
            }
        } else {
            uint64_t h = isurus_bm25_hash_bytes(qterms[i].tok, qterms[i].len);
            size_t tid = 0u;
            bool exact_found = isurus_bm25_term_find(idx, qterms[i].tok, qterms[i].len, h, &tid);
            if (exact_found) {
                isurus_tfi_score_term_weighted(idx, tid, i, 1.0, scores, last_q, match_count);
            }
            if (fuzzy) {
                size_t cp_len = isurus_tfi_utf8_strlen(qterms[i].tok, qterms[i].len);
                int max_d = isurus_tfi_max_edit_dist(cp_len);
                if (max_d > 0) {
                    for (j = 0u; j < idx->terms_len; j++) {
                        const isurus_bm25_term_t* t = &idx->terms[j];
                        int dist;
                        if (t->df == 0u) continue;
                        if (exact_found && j == tid) continue;
                        dist = isurus_tfi_damerau_levenshtein(
                            qterms[i].tok, qterms[i].len,
                            t->term, t->term_len, max_d);
                        if (dist > 0 && dist <= max_d) {
                            double w = isurus_tfi_fuzzy_decay(dist);
                            isurus_tfi_score_term_weighted(idx, j, i, w, scores, last_q, match_count);
                        }
                    }
                }
            }
        }
    }

    all_hits = (isurus_bm25_result_t*)malloc(idx->doc_count * sizeof(isurus_bm25_result_t));
    if (!all_hits) {
        free(scores);
        free(last_q);
        free(match_count);
        for (i = 0u; i < qlen; i++) free(qterms[i].tok);
        free(qterms);
        return ISURUS_BM25_ERR_NOMEM;
    }

    for (i = 0u; i < idx->docs_len; i++) {
        if (!idx->docs[i].active) continue;
        if (mode == ISURUS_BM25_MODE_AND) {
            if ((size_t)match_count[i] == qlen) {
                all_hits[hits_len].doc_id = idx->docs[i].doc_id;
                all_hits[hits_len].score = scores[i];
                hits_len++;
            }
        } else {
            if (match_count[i] > 0u) {
                all_hits[hits_len].doc_id = idx->docs[i].doc_id;
                all_hits[hits_len].score = scores[i];
                hits_len++;
            }
        }
    }

    if (hits_len > 1u) {
        qsort(all_hits, hits_len, sizeof(isurus_bm25_result_t), isurus_bm25_result_cmp);
    }

    if (out_total_matches) *out_total_matches = hits_len;
    to_copy = hits_len < max_results ? hits_len : max_results;
    if (to_copy > 0u && out_results) {
        memcpy(out_results, all_hits, to_copy * sizeof(isurus_bm25_result_t));
    }

    free(all_hits);
    free(scores);
    free(last_q);
    free(match_count);
    for (i = 0u; i < qlen; i++) free(qterms[i].tok);
    free(qterms);
    return (int)to_copy;
}

/* ============================================================================
 * 5. Faceted Aggregation Helpers
 * ============================================================================ */
static inline int isurus_tfi_facet_bucket_cmp(const void* a, const void* b) {
    const isurus_tfi_facet_bucket_t* fa = (const isurus_tfi_facet_bucket_t*)a;
    const isurus_tfi_facet_bucket_t* fb = (const isurus_tfi_facet_bucket_t*)b;
    if (fa->count > fb->count) return -1;
    if (fa->count < fb->count) return 1;
    return strcmp(fa->value, fb->value);
}

static inline void isurus_tfi_facet_add(isurus_tfi_facet_group_t* g, const char* value, size_t vlen) {
    size_t i;
    char tmp[ISURUS_TFI_MAX_FACET_VAL];
    if (!g || !value) return;

    while (vlen > 0u && (value[0] == ' ' || value[0] == '\t')) {
        value++;
        vlen--;
    }
    while (vlen > 0u && (value[vlen - 1u] == ' ' || value[vlen - 1u] == '\t')) {
        vlen--;
    }
    if (vlen == 0u) return;
    if (vlen >= sizeof(tmp)) vlen = sizeof(tmp) - 1u;
    memcpy(tmp, value, vlen);
    tmp[vlen] = '\0';

    for (i = 0u; i < g->len; i++) {
        if (strcmp(g->buckets[i].value, tmp) == 0) {
            g->buckets[i].count++;
            return;
        }
    }
    if (g->len < ISURUS_TFI_MAX_FACET_BUCKETS) {
        memcpy(g->buckets[g->len].value, tmp, vlen + 1u);
        g->buckets[g->len].count = 1u;
        g->len++;
    }
}

static inline void isurus_tfi_facet_add_csv(isurus_tfi_facet_group_t* g, const char* csv) {
    const char* p = csv;
    if (!g || !csv || csv[0] == '\0') return;
    while (*p != '\0') {
        const char* comma = strchr(p, ',');
        if (comma) {
            isurus_tfi_facet_add(g, p, (size_t)(comma - p));
            p = comma + 1;
        } else {
            isurus_tfi_facet_add(g, p, strlen(p));
            break;
        }
    }
}

static inline void isurus_tfi_facet_sort(isurus_tfi_facet_group_t* g) {
    if (!g || g->len <= 1u) return;
    qsort(g->buckets, g->len, sizeof(isurus_tfi_facet_bucket_t), isurus_tfi_facet_bucket_cmp);
}

/* ============================================================================
 * 6. Portable Little-Endian Serialization Helpers (for On-Disk Snapshot)
 * ============================================================================ */
static inline void isurus_tfi_put_u32_le(unsigned char* p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

static inline uint32_t isurus_tfi_get_u32_le(const unsigned char* p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void isurus_tfi_put_u64_le(unsigned char* p, uint64_t v) {
    isurus_tfi_put_u32_le(p, (uint32_t)(v & 0xFFFFFFFFu));
    isurus_tfi_put_u32_le(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFu));
}

static inline uint64_t isurus_tfi_get_u64_le(const unsigned char* p) {
    uint64_t lo = (uint64_t)isurus_tfi_get_u32_le(p);
    uint64_t hi = (uint64_t)isurus_tfi_get_u32_le(p + 4);
    return lo | (hi << 32);
}

static inline void isurus_tfi_put_f64_le(unsigned char* p, double v) {
    uint64_t bits = 0u;
    memcpy(&bits, &v, sizeof(bits));
    isurus_tfi_put_u64_le(p, bits);
}

static inline double isurus_tfi_get_f64_le(const unsigned char* p) {
    uint64_t bits = isurus_tfi_get_u64_le(p);
    double v = 0.0;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static inline int isurus_tfi_build_path(
    const char* dir,
    const char* filename,
    char* out,
    size_t out_cap
) {
    size_t dlen, flen;
    bool need_slash;
    if (!dir || dir[0] == '\0' || !filename || !out || out_cap == 0u) {
        return ISURUS_TFI_ERR_ARG;
    }
    dlen = strlen(dir);
    flen = strlen(filename);
    need_slash = (dir[dlen - 1u] != '/');
    if (dlen + (need_slash ? 1u : 0u) + flen + 1u > out_cap) {
        return ISURUS_TFI_ERR_ARG;
    }
    memcpy(out, dir, dlen);
    if (need_slash) out[dlen++] = '/';
    memcpy(out + dlen, filename, flen + 1u);
    return ISURUS_TFI_OK;
}

static inline int isurus_tfi_ensure_dir(const char* dir) {
    struct stat st;
    if (!dir || dir[0] == '\0') return ISURUS_TFI_ERR_ARG;
    if (stat(dir, &st) == 0) {
        return S_ISDIR(st.st_mode) ? ISURUS_TFI_OK : ISURUS_TFI_ERR_IO;
    }
    if (mkdir(dir, 0755) == 0 || errno == EEXIST) {
        return ISURUS_TFI_OK;
    }
    return ISURUS_TFI_ERR_IO;
}

#ifdef __cplusplus
}
#endif

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* ISURUS_SEARCHD_THAI_FUZZY_INDEX_H */
