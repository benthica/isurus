/*
 * Standalone strict ISO C99 ASan+UBSan test suite for runtime/isurus_nats_wire.h.
 *
 * Build & run (from repo root):
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *       -I runtime tests/test_nats_wire.c -o /tmp/test_nats_wire \
 *       && /tmp/test_nats_wire && rm -f /tmp/test_nats_wire
 */
#include "isurus_rt.h"
#include "isurus_nats_wire.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_true(const char *name, int cond) {
    if (cond) {
        printf("[PASS] %s\n", name);
        g_pass++;
    } else {
        printf("[FAIL] %s\n", name);
        g_fail++;
    }
}

static void check_eq_i64(const char *name, int64_t got, int64_t expected) {
    if (got == expected) {
        printf("[PASS] %s (got=%lld)\n", name, (long long)got);
        g_pass++;
    } else {
        printf("[FAIL] %s (got=%lld, expected=%lld)\n",
               name, (long long)got, (long long)expected);
        g_fail++;
    }
}

static void check_eq_bytes(
    const char *name,
    const uint8_t *got, size_t got_len,
    const char *expected, size_t exp_len) {
    if (got_len == exp_len && (exp_len == 0 || memcmp(got, expected, exp_len) == 0)) {
        printf("[PASS] %s (len=%lu)\n", name, (unsigned long)got_len);
        g_pass++;
    } else {
        printf("[FAIL] %s (got_len=%lu, exp_len=%lu)\n",
               name, (unsigned long)got_len, (unsigned long)exp_len);
        g_fail++;
    }
}

/* ---- Test 1: Wire encoders ---- */

static void test_encoders(void) {
    uint8_t buf[512];
    size_t len = 0;
    const char *json = "{\"verbose\":false,\"pedantic\":true,\"lang\":\"isurus\"}";
    const char *hdr = "NATS/1.0\r\nX-Trace-Id: abc123\r\n\r\n";
    const char *exp_hpub;
    const char *exp_hpub_reply;
    const uint8_t bin_payload[5] = { 'h', '\0', 'i', '\r', '\n' };
    const char *exp_pub_bin_prefix = "PUB bin.topic 5\r\n";

    /* CONNECT */
    check_eq_i64("encode CONNECT",
        isurus_nats_encode_connect(json, strlen(json), buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("CONNECT wire bytes", buf, len,
        "CONNECT {\"verbose\":false,\"pedantic\":true,\"lang\":\"isurus\"}\r\n",
        8U + strlen(json) + 2U);

    check_eq_i64("encode CONNECT buf too small",
        isurus_nats_encode_connect(json, strlen(json), buf, 10U, &len),
        ISURUS_NATS_ERR_BUF_SMALL);
    check_eq_i64("encode CONNECT bad json",
        isurus_nats_encode_connect("not-json", 8U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_SYNTAX);

    /* PUB without reply */
    check_eq_i64("encode PUB simple",
        isurus_nats_encode_pub("orders.created", 14U, NULL, 0,
            (const uint8_t *)"hello", 5U, buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("PUB simple wire bytes", buf, len,
        "PUB orders.created 5\r\nhello\r\n", 29U);

    /* PUB with reply */
    check_eq_i64("encode PUB reply",
        isurus_nats_encode_pub("req.echo", 8U, "_INBOX.42", 9U,
            (const uint8_t *)"ping", 4U, buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("PUB reply wire bytes", buf, len,
        "PUB req.echo _INBOX.42 4\r\nping\r\n", 32U);

    /* PUB empty payload */
    check_eq_i64("encode PUB empty",
        isurus_nats_encode_pub("notify.empty", 12U, NULL, 0,
            NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("PUB empty wire bytes", buf, len,
        "PUB notify.empty 0\r\n\r\n", 22U);

    /* PUB binary payload */
    check_eq_i64("encode PUB binary",
        isurus_nats_encode_pub("bin.topic", 9U, NULL, 0,
            bin_payload, sizeof(bin_payload), buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_true("PUB binary prefix + body + CRLF",
        len == strlen(exp_pub_bin_prefix) + 5U + 2U &&
        memcmp(buf, exp_pub_bin_prefix, strlen(exp_pub_bin_prefix)) == 0 &&
        memcmp(buf + strlen(exp_pub_bin_prefix), bin_payload, 5U) == 0 &&
        memcmp(buf + strlen(exp_pub_bin_prefix) + 5U, "\r\n", 2U) == 0);

    /* HPUB without reply */
    exp_hpub = "HPUB events.user 32 37\r\nNATS/1.0\r\nX-Trace-Id: abc123\r\n\r\nworld\r\n";
    check_eq_i64("encode HPUB simple",
        isurus_nats_encode_hpub("events.user", 11U, NULL, 0,
            (const uint8_t *)hdr, strlen(hdr),
            (const uint8_t *)"world", 5U, buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("HPUB simple wire bytes", buf, len, exp_hpub, strlen(exp_hpub));

    /* HPUB with reply */
    exp_hpub_reply = "HPUB rpc.math _INBOX.99 32 35\r\nNATS/1.0\r\nX-Trace-Id: abc123\r\n\r\n123\r\n";
    check_eq_i64("encode HPUB reply",
        isurus_nats_encode_hpub("rpc.math", 8U, "_INBOX.99", 9U,
            (const uint8_t *)hdr, strlen(hdr),
            (const uint8_t *)"123", 3U, buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("HPUB reply wire bytes", buf, len, exp_hpub_reply, strlen(exp_hpub_reply));

    /* HPUB rejects malformed header block */
    check_eq_i64("encode HPUB bad header",
        isurus_nats_encode_hpub("events.user", 11U, NULL, 0,
            (const uint8_t *)"HTTP/1.1\r\n\r\n", 12U,
            NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_HEADER);

    /* SUB without queue */
    check_eq_i64("encode SUB simple",
        isurus_nats_encode_sub("orders.*", 8U, NULL, 0, "1", 1U,
            buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("SUB simple wire bytes", buf, len, "SUB orders.* 1\r\n", 16U);

    /* SUB with queue */
    check_eq_i64("encode SUB queue",
        isurus_nats_encode_sub("jobs.>", 6U, "workers", 7U, "42", 2U,
            buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("SUB queue wire bytes", buf, len, "SUB jobs.> workers 42\r\n", 23U);

    /* UNSUB without and with max_msgs */
    check_eq_i64("encode UNSUB",
        isurus_nats_encode_unsub("42", 2U, 0, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("UNSUB wire bytes", buf, len, "UNSUB 42\r\n", 10U);

    check_eq_i64("encode UNSUB max_msgs",
        isurus_nats_encode_unsub("42", 2U, 100U, 1, buf, sizeof(buf), &len),
        ISURUS_NATS_OK);
    check_eq_bytes("UNSUB max_msgs wire bytes", buf, len, "UNSUB 42 100\r\n", 14U);

    /* PING / PONG */
    check_eq_i64("encode PING", isurus_nats_encode_ping(buf, sizeof(buf), &len), ISURUS_NATS_OK);
    check_eq_bytes("PING wire bytes", buf, len, "PING\r\n", 6U);

    check_eq_i64("encode PONG", isurus_nats_encode_pong(buf, sizeof(buf), &len), ISURUS_NATS_OK);
    check_eq_bytes("PONG wire bytes", buf, len, "PONG\r\n", 6U);
}

/* ---- Test 2: CRLF / space / control-char injection rejection ---- */

static void test_injection_rejection(void) {
    uint8_t buf[256];
    size_t len = 0;
    const char *hdr = "NATS/1.0\r\n\r\n";

    /* CONNECT CRLF injection */
    check_eq_i64("CONNECT rejects CRLF",
        isurus_nats_encode_connect("{\"a\":1}\r\nPING", 13U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_SYNTAX);
    check_eq_i64("CONNECT rejects embedded LF",
        isurus_nats_encode_connect("{\"a\":\"x\ny\"}", 11U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("CONNECT rejects embedded NUL",
        isurus_nats_encode_connect("{\"a\":\"x\0y\"}", 11U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);

    /* PUB injection */
    check_eq_i64("PUB rejects CR in subject",
        isurus_nats_encode_pub("foo\rbar", 7U, NULL, 0, NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("PUB rejects LF in subject",
        isurus_nats_encode_pub("foo\nbar", 7U, NULL, 0, NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("PUB rejects space in subject",
        isurus_nats_encode_pub("foo bar", 7U, NULL, 0, NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("PUB rejects wildcard in subject",
        isurus_nats_encode_pub("foo.*", 5U, NULL, 0, NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("PUB rejects CRLF in reply_to",
        isurus_nats_encode_pub("foo", 3U, "r\r\nSUB > 99", 11U, NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("PUB rejects space in reply_to",
        isurus_nats_encode_pub("foo", 3U, "r 1", 3U, NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);

    /* HPUB injection */
    check_eq_i64("HPUB rejects CRLF in subject",
        isurus_nats_encode_hpub("a\r\nb", 4U, NULL, 0,
            (const uint8_t *)hdr, strlen(hdr), NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("HPUB rejects space in reply_to",
        isurus_nats_encode_hpub("a.b", 3U, "rep ly", 6U,
            (const uint8_t *)hdr, strlen(hdr), NULL, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);

    /* SUB injection */
    check_eq_i64("SUB rejects space in subject",
        isurus_nats_encode_sub("a b", 3U, NULL, 0, "1", 1U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("SUB rejects CRLF in queue",
        isurus_nats_encode_sub("a.*", 3U, "q\r\n", 3U, "1", 1U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("SUB rejects space in sid",
        isurus_nats_encode_sub("a.*", 3U, NULL, 0, "1 2", 3U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("SUB rejects tab in sid",
        isurus_nats_encode_sub("a.*", 3U, NULL, 0, "1\t2", 3U, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);

    /* UNSUB injection */
    check_eq_i64("UNSUB rejects CRLF in sid",
        isurus_nats_encode_unsub("9\r\nPING", 7U, 0, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("UNSUB rejects space in sid",
        isurus_nats_encode_unsub("9 1", 3U, 0, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
    check_eq_i64("UNSUB rejects empty sid",
        isurus_nats_encode_unsub("", 0U, 0, 0, buf, sizeof(buf), &len),
        ISURUS_NATS_ERR_INJECTION);
}

/* ---- Test 3: Streaming parser helper & verification ---- */

static void verify_stream_frames(const char *label, const uint8_t *stream, size_t stream_len, size_t chunk_sz) {
    isurus_nats_parser_t p;
    isurus_nats_frame_t f;
    size_t off = 0;
    int frame_idx = 0;

    isurus_nats_parser_init(&p, 1024U, 1024U);

    while (off < stream_len) {
        size_t take = (stream_len - off < chunk_sz) ? (stream_len - off) : chunk_sz;
        size_t consumed = 0;
        int rc = isurus_nats_parser_feed(&p, stream + off, take, &consumed, &f);
        off += consumed;

        if (rc == ISURUS_NATS_NEED_MORE) {
            continue;
        }
        if (rc != ISURUS_NATS_OK) {
            char msg[128];
            snprintf(msg, sizeof(msg), "%s unexpected error rc=%d at frame %d", label, rc, frame_idx);
            check_true(msg, 0);
            break;
        }

        switch (frame_idx) {
        case 0:
            check_eq_i64("frame 0 INFO type", f.type, ISURUS_NATS_FRAME_INFO);
            check_true("frame 0 INFO json",
                f.info_json != NULL && strcmp(f.info_json, "{\"server_id\":\"N1\",\"max_payload\":1048576}") == 0);
            break;
        case 1:
            check_eq_i64("frame 1 +OK type", f.type, ISURUS_NATS_FRAME_OK);
            break;
        case 2:
            check_eq_i64("frame 2 PING type", f.type, ISURUS_NATS_FRAME_PING);
            break;
        case 3:
            check_eq_i64("frame 3 PONG type", f.type, ISURUS_NATS_FRAME_PONG);
            break;
        case 4:
            check_eq_i64("frame 4 -ERR type", f.type, ISURUS_NATS_FRAME_ERR);
            check_true("frame 4 -ERR msg",
                f.err_msg != NULL && strcmp(f.err_msg, "Authorization Violation") == 0);
            break;
        case 5:
            check_eq_i64("frame 5 MSG no-reply type", f.type, ISURUS_NATS_FRAME_MSG);
            check_true("frame 5 MSG subj/sid/reply/payload",
                f.subject != NULL && strcmp(f.subject, "orders.new") == 0 &&
                f.sid != NULL && strcmp(f.sid, "1") == 0 &&
                f.reply_to == NULL &&
                f.payload_len == 5U && memcmp(f.payload, "hello", 5U) == 0);
            break;
        case 6:
            check_eq_i64("frame 6 MSG binary+reply type", f.type, ISURUS_NATS_FRAME_MSG);
            check_true("frame 6 MSG binary+reply fields",
                f.subject != NULL && strcmp(f.subject, "bin.data") == 0 &&
                f.sid != NULL && strcmp(f.sid, "2") == 0 &&
                f.reply_to != NULL && strcmp(f.reply_to, "_INBOX.7") == 0 &&
                f.payload_len == 5U && memcmp(f.payload, "a\r\n\0b", 5U) == 0);
            break;
        case 7:
            check_eq_i64("frame 7 MSG empty type", f.type, ISURUS_NATS_FRAME_MSG);
            check_true("frame 7 MSG empty payload",
                f.subject != NULL && strcmp(f.subject, "tick.zero") == 0 &&
                f.payload_len == 0U && f.payload != NULL);
            break;
        case 8:
            check_eq_i64("frame 8 HMSG no-reply type", f.type, ISURUS_NATS_FRAME_HMSG);
            check_true("frame 8 HMSG header/payload split",
                f.subject != NULL && strcmp(f.subject, "hdr.evt") == 0 &&
                f.sid != NULL && strcmp(f.sid, "3") == 0 &&
                f.reply_to == NULL &&
                f.headers_len == 24U &&
                memcmp(f.headers, "NATS/1.0\r\nKey: Value\r\n\r\n", 24U) == 0 &&
                f.payload_len == 4U && memcmp(f.payload, "body", 4U) == 0);
            break;
        case 9:
            check_eq_i64("frame 9 HMSG reply type", f.type, ISURUS_NATS_FRAME_HMSG);
            check_true("frame 9 HMSG reply+status split",
                f.subject != NULL && strcmp(f.subject, "rpc.fail") == 0 &&
                f.sid != NULL && strcmp(f.sid, "4") == 0 &&
                f.reply_to != NULL && strcmp(f.reply_to, "_INBOX.8") == 0 &&
                f.headers_len == 30U &&
                memcmp(f.headers, "NATS/1.0 503 No Responders\r\n\r\n", 30U) == 0 &&
                f.payload_len == 0U);
            break;
        default:
            check_true("unexpected extra frame", 0);
            break;
        }

        isurus_nats_frame_free(&f);
        frame_idx++;
    }

    check_eq_i64(label, frame_idx, 10);
    isurus_nats_parser_destroy(&p);
}

static void test_streaming_parser(void) {
    uint8_t stream[1024];
    size_t slen = 0;
    const char *part;

    /* INFO */
    part = "INFO {\"server_id\":\"N1\",\"max_payload\":1048576}\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* +OK */
    part = "+OK\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* PING */
    part = "PING\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* PONG */
    part = "PONG\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* -ERR */
    part = "-ERR 'Authorization Violation'\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* MSG no reply */
    part = "MSG orders.new 1 5\r\nhello\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* MSG reply + binary payload */
    part = "MSG bin.data 2 _INBOX.7 5\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    memcpy(stream + slen, "a\r\n\0b", 5U); slen += 5U;
    memcpy(stream + slen, "\r\n", 2U); slen += 2U;
    /* MSG zero-length payload */
    part = "MSG tick.zero 1 0\r\n\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* HMSG no reply (header=24, payload=4, total=28) */
    part = "HMSG hdr.evt 3 24 28\r\nNATS/1.0\r\nKey: Value\r\n\r\nbody\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);
    /* HMSG reply + status header (header=30, payload=0, total=30) */
    part = "HMSG rpc.fail 4 _INBOX.8 30 30\r\nNATS/1.0 503 No Responders\r\n\r\n\r\n";
    memcpy(stream + slen, part, strlen(part)); slen += strlen(part);

    verify_stream_frames("stream 1-byte chunks", stream, slen, 1U);
    verify_stream_frames("stream 3-byte chunks", stream, slen, 3U);
    verify_stream_frames("stream full buffer", stream, slen, slen);
}

/* ---- Test 4: Parser limits & error handling ---- */

static void test_parser_limits_and_errors(void) {
    isurus_nats_parser_t p;
    isurus_nats_frame_t f;
    size_t consumed = 0;
    const char *msg;

    isurus_nats_parser_init(&p, 16U, 32U);

    /* Oversized MSG payload */
    msg = "MSG big.sub 1 17\r\n";
    check_eq_i64("oversized MSG rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_PAYLOAD_LIMIT);

    /* Oversized HMSG total payload */
    msg = "HMSG big.h 1 12 20\r\n";
    check_eq_i64("oversized HMSG rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_PAYLOAD_LIMIT);

    /* Oversized control line */
    msg = "INFO {\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\":1}\r\n";
    check_eq_i64("oversized control line rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_LINE_LIMIT);

    /* Bare LF rejected */
    msg = "PING\n";
    check_eq_i64("bare LF rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_SYNTAX);

    /* Unknown verb rejected */
    msg = "FOOBAR\r\n";
    check_eq_i64("unknown verb rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_SYNTAX);

    /* HMSG header > total rejected */
    msg = "HMSG a.b 1 15 12\r\n";
    check_eq_i64("HMSG hdr > total rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_HEADER);

    /* HMSG bad header magic rejected after body arrives */
    isurus_nats_parser_destroy(&p);
    isurus_nats_parser_init(&p, 128U, 128U);
    msg = "HMSG a.b 1 12 12\r\nBAD!/1.0\r\n\r\n\r\n";
    check_eq_i64("HMSG bad magic rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_HEADER);

    /* Missing trailing CRLF after MSG body */
    msg = "MSG a.b 1 3\r\nabcXX";
    check_eq_i64("MSG bad trailing CR rejected",
        isurus_nats_parser_feed(&p, (const uint8_t *)msg, strlen(msg), &consumed, &f),
        ISURUS_NATS_ERR_SYNTAX);

    isurus_nats_parser_destroy(&p);
}

/* ---- Test 5: Wildcard subject validator & matcher ---- */

static void test_subject_matching(void) {
    /* Validation */
    check_eq_i64("valid concrete", isurus_nats_validate_subject_cstr("foo.bar.baz", 0), ISURUS_NATS_OK);
    check_eq_i64("valid single token", isurus_nats_validate_subject_cstr("foo", 0), ISURUS_NATS_OK);
    check_eq_i64("valid star wildcard", isurus_nats_validate_subject_cstr("foo.*.baz", 1), ISURUS_NATS_OK);
    check_eq_i64("valid gt wildcard", isurus_nats_validate_subject_cstr("foo.>", 1), ISURUS_NATS_OK);
    check_eq_i64("valid bare gt", isurus_nats_validate_subject_cstr(">", 1), ISURUS_NATS_OK);
    check_eq_i64("valid bare star", isurus_nats_validate_subject_cstr("*", 1), ISURUS_NATS_OK);

    check_eq_i64("reject empty", isurus_nats_validate_subject_cstr("", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject leading dot", isurus_nats_validate_subject_cstr(".foo", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject trailing dot", isurus_nats_validate_subject_cstr("foo.", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject empty token", isurus_nats_validate_subject_cstr("foo..bar", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject whitespace", isurus_nats_validate_subject_cstr("foo bar", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject CR", isurus_nats_validate_subject_cstr("foo\rbar", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject tab", isurus_nats_validate_subject_cstr("foo\tbar", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject partial star", isurus_nats_validate_subject_cstr("foo.a*.bar", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject partial gt", isurus_nats_validate_subject_cstr("foo.a>", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject mid gt", isurus_nats_validate_subject_cstr("foo.>.bar", 1), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject star in concrete", isurus_nats_validate_subject_cstr("foo.*", 0), ISURUS_NATS_ERR_SUBJECT);
    check_eq_i64("reject gt in concrete", isurus_nats_validate_subject_cstr("foo.>", 0), ISURUS_NATS_ERR_SUBJECT);

    /* Matching */
    check_true("exact match", isurus_nats_subject_matches_cstr("foo.bar", "foo.bar"));
    check_true("exact mismatch", !isurus_nats_subject_matches_cstr("foo.bar", "foo.baz"));
    check_true("exact length mismatch", !isurus_nats_subject_matches_cstr("foo.bar", "foo.bar.baz"));

    check_true("* matches single middle token", isurus_nats_subject_matches_cstr("foo.*.baz", "foo.bar.baz"));
    check_true("* does not match zero tokens", !isurus_nats_subject_matches_cstr("foo.*.baz", "foo.baz"));
    check_true("* does not match two tokens", !isurus_nats_subject_matches_cstr("foo.*.baz", "foo.a.b.baz"));
    check_true("* matches single token subject", isurus_nats_subject_matches_cstr("*", "hello"));
    check_true("* does not match two token subject", !isurus_nats_subject_matches_cstr("*", "hello.world"));

    check_true("> matches 1 tail token", isurus_nats_subject_matches_cstr("foo.>", "foo.bar"));
    check_true("> matches many tail tokens", isurus_nats_subject_matches_cstr("foo.>", "foo.bar.baz.qux"));
    check_true("> does NOT match 0 tail tokens", !isurus_nats_subject_matches_cstr("foo.>", "foo"));
    check_true("bare > matches any valid subject", isurus_nats_subject_matches_cstr(">", "a.b.c"));
    check_true("combined * and >", isurus_nats_subject_matches_cstr("orders.*.>", "orders.us.created.v1"));
    check_true("combined * and > needs tail", !isurus_nats_subject_matches_cstr("orders.*.>", "orders.us"));

    /* Invalid inputs to matcher return 0 */
    check_true("invalid pattern returns 0", !isurus_nats_subject_matches_cstr("foo.>.bar", "foo.x.bar"));
    check_true("invalid subject returns 0", !isurus_nats_subject_matches_cstr("foo.>", "foo..bar"));
    check_true("wildcard in subject returns 0", !isurus_nats_subject_matches_cstr(">", "foo.*"));
}

int main(void) {
    /* Confirm runtime co-inclusion works cleanly */
    isurus_print("nats_wire_test_start");

    test_encoders();
    test_injection_rejection();
    test_streaming_parser();
    test_parser_limits_and_errors();
    test_subject_matching();

    printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
