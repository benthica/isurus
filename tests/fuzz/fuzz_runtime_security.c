#define _GNU_SOURCE
/*
 * fuzz_runtime_security.c — Strict ISO C99 ASan/UBSan fuzzer for Isurus
 * security-critical runtime headers:
 *   - runtime/isurus_os_sandbox.h    (Seatbelt SBPL profile builder)
 *   - runtime/isurus_pg_wire.h       (PostgreSQL v3 wire frame & row decoders)
 *   - runtime/isurus_tls_transport.h (ALPN CSV encoder & IP literal parser)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_os_sandbox.h"
#include "isurus_pg_wire.h"
#include "isurus_tls_transport.h"

typedef struct {
    uint64_t s;
} isurus_fuzz_rng_t;

static inline uint64_t isurus_fuzz_next(isurus_fuzz_rng_t *r) {
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 2685821657736338717ULL;
}

static inline void isurus_fuzz_fill_bytes(isurus_fuzz_rng_t *r, uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        buf[i] = (uint8_t)(isurus_fuzz_next(r) & 0xFFu);
    }
}

static inline void isurus_fuzz_fill_cstr(isurus_fuzz_rng_t *r, char *buf, size_t cap) {
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyz0123456789/._-:, \"\\\n\r\t[]()!@#$%^&*";
    size_t alpha_len = sizeof(alphabet) - 1u;
    size_t n = (cap > 1u) ? (size_t)(isurus_fuzz_next(r) % cap) : 0u;
    for (size_t i = 0; i < n; i++) {
        buf[i] = alphabet[isurus_fuzz_next(r) % alpha_len];
    }
    buf[n] = '\0';
}

static inline void fuzz_seatbelt_builder(isurus_fuzz_rng_t *r) {
    uint32_t allow_mask = (uint32_t)(isurus_fuzz_next(r) & 0x1Fu);
    char ro_bufs[3][96];
    char rw_bufs[3][96];
    const char *ro_ptrs[3];
    const char *rw_ptrs[3];
    size_t ro_cnt = (size_t)(isurus_fuzz_next(r) % 4u);
    size_t rw_cnt = (size_t)(isurus_fuzz_next(r) % 4u);

    for (size_t i = 0; i < ro_cnt; i++) {
        isurus_fuzz_fill_cstr(r, ro_bufs[i], sizeof(ro_bufs[i]));
        ro_ptrs[i] = ro_bufs[i];
    }
    for (size_t i = 0; i < rw_cnt; i++) {
        isurus_fuzz_fill_cstr(r, rw_bufs[i], sizeof(rw_bufs[i]));
        rw_ptrs[i] = rw_bufs[i];
    }

    char *profile = NULL;
    char **params = NULL;
    size_t param_strs = 0;
    int rc = isurus_sandbox_build_seatbelt_profile(
        allow_mask,
        ro_cnt ? ro_ptrs : NULL, ro_cnt,
        rw_cnt ? rw_ptrs : NULL, rw_cnt,
        &profile, &params, &param_strs);
    if (rc == 0) {
        free(profile);
        isurus_sb_free_params(params, param_strs);
    }
}

static inline void fuzz_pg_wire(isurus_fuzz_rng_t *r) {
    uint8_t buf[256];
    size_t len = (size_t)(isurus_fuzz_next(r) % sizeof(buf));
    isurus_fuzz_fill_bytes(r, buf, len);
    if (len >= 5u && (isurus_fuzz_next(r) & 1u)) {
        static const uint8_t types[] = {'R', 'S', 'K', 'Z', 'T', 'D', 'C', 'E', 'N'};
        buf[0] = types[isurus_fuzz_next(r) % sizeof(types)];
        uint32_t mlen = (uint32_t)(len - 1u);
        isurus_pg_write_u32_be(buf + 1u, mlen);
    }

    isurus_pg_frame_t frame;
    if (isurus_pg_parse_frame(buf, len, 4096u, &frame) == ISURUS_PG_OK) {
        isurus_pg_auth_t auth;
        if (isurus_pg_decode_auth(&frame, &auth) == ISURUS_PG_OK) {
            isurus_pg_sasl_iter_t sit;
            if (isurus_pg_sasl_iter_init(&auth, &sit) == ISURUS_PG_OK) {
                const char *mech = NULL;
                size_t mech_len = 0;
                int guard = 0;
                while (guard++ < 32 &&
                       isurus_pg_sasl_iter_next(&sit, &mech, &mech_len) == ISURUS_PG_OK) {
                    (void)mech;
                    (void)mech_len;
                }
            }
        }
        isurus_pg_param_status_t ps;
        (void)isurus_pg_decode_param_status(&frame, &ps);
        isurus_pg_backend_key_t bk;
        (void)isurus_pg_decode_backend_key_data(&frame, &bk);
        isurus_pg_ready_t rfq;
        (void)isurus_pg_decode_ready_for_query(&frame, &rfq);

        isurus_pg_row_desc_iter_t rdit;
        if (isurus_pg_row_desc_init(&frame, &rdit) == ISURUS_PG_OK) {
            isurus_pg_field_desc_t col;
            int guard = 0;
            while (guard++ < 64 && isurus_pg_row_desc_next(&rdit, &col) == ISURUS_PG_OK) {
                (void)col;
            }
        }
        isurus_pg_data_row_iter_t drit;
        if (isurus_pg_data_row_init(&frame, &drit) == ISURUS_PG_OK) {
            isurus_pg_bytes_t field;
            int guard = 0;
            while (guard++ < 64 && isurus_pg_data_row_next(&drit, &field) == ISURUS_PG_OK) {
                (void)field;
            }
        }
        isurus_pg_cmd_complete_t cmd;
        (void)isurus_pg_decode_cmd_complete(&frame, &cmd);
        isurus_pg_error_t einfo;
        (void)isurus_pg_decode_error_or_notice(&frame, &einfo);
    }
}

static inline void fuzz_tls_helpers(isurus_fuzz_rng_t *r) {
    char csv[300];
    unsigned char out[256];
    size_t out_len = 0;
    isurus_fuzz_fill_cstr(r, csv, sizeof(csv));
    (void)isurus_tls_tr_encode_alpn_csv(csv, out, sizeof(out), &out_len);
    (void)isurus_tls_tr_is_ip_literal(csv);
}

int main(int argc, char **argv) {
    unsigned long iters = 10000UL;
    uint64_t seed = 0x1337C0DECAFEBABEULL;

    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--iters") == 0) {
            iters = strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--seed") == 0) {
            seed = strtoull(argv[++i], NULL, 0);
        }
    }

    isurus_fuzz_rng_t rng;
    rng.s = seed ? seed : 1ULL;

    for (unsigned long i = 0; i < iters; i++) {
        fuzz_seatbelt_builder(&rng);
        fuzz_pg_wire(&rng);
        fuzz_tls_helpers(&rng);
    }

    printf("[fuzz_runtime_security] PASS (%lu iterations, seed=0x%llx)\n",
           iters, (unsigned long long)seed);
    return 0;
}
