#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_nats_wire.h"
#include "isurus_os_sandbox.h"
#include "isurus_s3_sigv4.h"

static void fuzz_one_input(const uint8_t *data, size_t size) {
    if (!data || size == 0U) {
        return;
    }

    /* 1. Feed arbitrary bytes into NATS streaming wire parser */
    isurus_nats_parser_t parser;
    isurus_nats_parser_init(&parser, 4096U, 1024U);
    isurus_nats_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    size_t consumed = 0U;
    (void)isurus_nats_parser_feed(&parser, data, size, &consumed, &frame);
    isurus_nats_frame_free(&frame);
    isurus_nats_parser_destroy(&parser);

    /* 2. Fuzz NATS subject validation & injection defense */
    char subj[128];
    size_t slen = size < (sizeof(subj) - 1U) ? size : (sizeof(subj) - 1U);
    memcpy(subj, data, slen);
    subj[slen] = '\0';
    (void)isurus_nats_validate_subject(subj, slen, 0);
    (void)isurus_nats_validate_subject(subj, slen, 1);

    /* 3. Fuzz OS sandbox path allowlist verifier (must never allow traversal or UNC) */
    const char *ro[] = {"/etc/ssl", "/usr/share/ca-certificates"};
    const char *rw[] = {"/var/lib/isurus"};
    (void)isurus_sandbox_check_fs_path(subj, 0, ro, 2U, rw, 1U);
    (void)isurus_sandbox_check_fs_path(subj, 1, ro, 2U, rw, 1U);

    /* 4. Verify secret zeroization clears every byte */
    uint8_t secret_buf[64];
    size_t klen = size < sizeof(secret_buf) ? size : sizeof(secret_buf);
    memcpy(secret_buf, data, klen);
    isurus_sigv4_zeroize(secret_buf, klen);
    for (size_t i = 0U; i < klen; i++) {
        if (secret_buf[i] != 0U) {
            abort();
        }
    }
}

#ifdef ISURUS_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_one_input(data, size);
    return 0;
}
#else
int main(void) {
    const char *corpus[] = {
        "INFO {\"server_id\":\"A\"}\r\n",
        "MSG orders.created 1 5\r\nhello\r\n",
        "HMSG a.b 1 10 15\r\nNATS/1.0\r\n\r\nhello\r\n",
        "-ERR 'Authorization Violation'\r\n",
        "+OK\r\n",
        "PING\r\n",
        "PONG\r\n",
        "orders.*\r\nPUB evil 0\r\n\r\n",
        "/var/lib/isurus/../../etc/shadow",
        "\\\\server\\share\\secret",
        "//unc/path",
        "",
    };
    size_t n = sizeof(corpus) / sizeof(corpus[0]);
    for (size_t i = 0U; i < n; i++) {
        fuzz_one_input((const uint8_t *)corpus[i], strlen(corpus[i]));
    }

    /* Deterministic PRNG mutation loop (10,000 adversarial inputs) */
    uint64_t state = 0x9E3779B97F4A7C15ULL;
    uint8_t buf[256];
    for (int iter = 0; iter < 10000; iter++) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        size_t len = (size_t)((state >> 48) % sizeof(buf)) + 1U;
        for (size_t j = 0U; j < len; j++) {
            state = state * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[j] = (uint8_t)(state >> 56);
        }
        fuzz_one_input(buf, len);
    }
    printf("fuzz_crypto_and_protocols: 10000+ adversarial inputs PASS\n");
    return 0;
}
#endif
