#include "isurus_rt.h"
#include "isurus_smtp_mime.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_ehlo_multiline_and_caps(void) {
    const char* ehlo_resp =
        "250-smtp.example.org Hello client.example.org\r\n"
        "250-PIPELINING\r\n"
        "250-SIZE 35882577\r\n"
        "250-STARTTLS\r\n"
        "250-8BITMIME\r\n"
        "250-SMTPUTF8\r\n"
        "250 AUTH PLAIN LOGIN XOAUTH2 CRAM-MD5\r\n";
    size_t n = strlen(ehlo_resp);

    /* One-shot parse */
    isurus_smtp_reply r;
    size_t consumed = 0U;
    assert(isurus_smtp_parse_reply(ehlo_resp, n, &consumed, &r) == ISURUS_SMTP_OK);
    assert(consumed == n);
    assert(r.code == 250);
    assert(r.complete);
    assert(r.line_count == 7U);
    assert(r.caps.starttls);
    assert(r.caps.auth);
    assert(r.caps.auth_plain);
    assert(r.caps.auth_login);
    assert(r.caps.auth_xoauth2);
    assert(r.caps.auth_cram_md5);
    assert(r.caps.size);
    assert(r.caps.max_size == 35882577ULL);
    assert(r.caps.eightbitmime);
    assert(r.caps.pipelining);
    assert(r.caps.smtputf8);

    /* 1-byte incremental streaming parse */
    isurus_smtp_reply_parser p;
    isurus_smtp_reply_parser_init(&p);
    int rc = ISURUS_SMTP_NEED_MORE;
    for (size_t i = 0U; i < n; i++) {
        size_t c = 0U;
        rc = isurus_smtp_reply_parser_feed(&p, ehlo_resp + i, 1U, &c, &r);
        assert(c == 1U);
        if (i + 1U < n) {
            assert(rc == ISURUS_SMTP_NEED_MORE);
        }
    }
    assert(rc == ISURUS_SMTP_OK);
    assert(r.code == 250 && r.caps.starttls && r.caps.auth_plain && r.caps.max_size == 35882577ULL);

    /* Bare 3-digit final reply (RFC 5321 §4.2.1) */
    const char* bare = "250\r\n";
    assert(isurus_smtp_parse_reply(bare, strlen(bare), &consumed, &r) == ISURUS_SMTP_OK);
    assert(r.code == 250 && r.line_count == 1U);

    /* Malformed: mismatched continuation code */
    const char* bad_code = "250-Hello\r\n220 Bye\r\n";
    assert(isurus_smtp_parse_reply(bad_code, strlen(bad_code), &consumed, &r) == ISURUS_SMTP_ERR_MALFORMED);

    /* Malformed: bare LF */
    const char* bad_lf = "250 OK\n";
    assert(isurus_smtp_parse_reply(bad_lf, strlen(bad_lf), &consumed, &r) == ISURUS_SMTP_ERR_MALFORMED);

    printf("[PASS] test_ehlo_multiline_and_caps\n");
}

static void test_command_encoders_and_auth_plain(void) {
    char buf[512];
    size_t len = 0U;

    assert(isurus_smtp_encode_ehlo("client.isurus.dev", buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "EHLO client.isurus.dev\r\n") == 0);

    assert(isurus_smtp_encode_starttls(buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "STARTTLS\r\n") == 0);

    /* AUTH PLAIN: \0alice\0s3cr3t -> base64 "AGFsaWNlAHMzY3IzdA==" */
    assert(isurus_smtp_encode_auth_plain(NULL, "alice", "s3cr3t", buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "AUTH PLAIN AGFsaWNlAHMzY3IzdA==\r\n") == 0);

    /* Verify decoded bytes match "\0alice\0s3cr3t" */
    const char* b64 = buf + 11;
    size_t b64_len = len - 13U;
    uint8_t dec[64];
    size_t dec_len = 0U;
    assert(isurus_smtp_base64_decode(b64, b64_len, dec, sizeof(dec), &dec_len) == ISURUS_SMTP_OK);
    assert(dec_len == 13U);
    assert(memcmp(dec, "\0alice\0s3cr3t", 13U) == 0);

    assert(isurus_smtp_encode_mail_from("alice@example.org", 1024U, true, buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "MAIL FROM:<alice@example.org> SIZE=1024 BODY=8BITMIME\r\n") == 0);

    assert(isurus_smtp_encode_mail_from("", 0U, false, buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "MAIL FROM:<>\r\n") == 0);

    assert(isurus_smtp_encode_rcpt_to("bob@example.org", buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "RCPT TO:<bob@example.org>\r\n") == 0);

    assert(isurus_smtp_encode_data(buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "DATA\r\n") == 0);

    assert(isurus_smtp_encode_rset(buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "RSET\r\n") == 0);

    assert(isurus_smtp_encode_quit(buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strcmp(buf, "QUIT\r\n") == 0);

    printf("[PASS] test_command_encoders_and_auth_plain\n");
}

static void test_injection_rejection(void) {
    char buf[512];
    size_t len = 0U;

    /* EHLO domain injection */
    assert(isurus_smtp_encode_ehlo("evil.com\r\nQUIT", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);
    assert(isurus_smtp_encode_ehlo("bad host", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);
    assert(isurus_smtp_encode_ehlo("a<b>c", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);

    /* AUTH PLAIN injection */
    assert(isurus_smtp_encode_auth_plain(NULL, "alice\r\n", "pw", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);
    assert(isurus_smtp_encode_auth_plain(NULL, "alice", "pw\nRCPT TO:<x@y>", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);

    /* MAIL FROM / RCPT TO injection */
    assert(isurus_smtp_encode_mail_from("a@b.com>\r\nRCPT TO:<evil@x.com", 0U, false, buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);
    assert(isurus_smtp_encode_rcpt_to("bob@example.org\r\nDATA", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);
    assert(isurus_smtp_encode_rcpt_to("bob<@example.org", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);
    assert(isurus_smtp_encode_rcpt_to("", buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);

    /* Header injection in MIME message builder */
    const char* to[] = { "bob@example.org" };
    isurus_smtp_message bad_subj = {
        .from = "alice@example.org",
        .to = to,
        .to_count = 1U,
        .subject = "Hi\r\nBcc: evil@attacker.invalid",
        .text_body = "hello"
    };
    assert(isurus_smtp_build_message(&bad_subj, buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);

    isurus_smtp_attachment bad_att = {
        .filename = "report.pdf\"\r\nX-Evil: 1",
        .content_type = "application/pdf",
        .data = (const uint8_t*)"PDF",
        .data_len = 3U
    };
    isurus_smtp_message bad_msg_att = {
        .from = "alice@example.org",
        .to = to,
        .to_count = 1U,
        .subject = "Report",
        .text_body = "attached",
        .attachments = &bad_att,
        .attachment_count = 1U
    };
    assert(isurus_smtp_build_message(&bad_msg_att, buf, sizeof(buf), &len) == ISURUS_SMTP_ERR_INJECTION);

    printf("[PASS] test_injection_rejection\n");
}

static void test_mime_builder(void) {
    char buf[4096];
    size_t len = 0U;
    const char* to[] = { "bob@example.org", "carol@example.org" };

    /* 1. Plain text only */
    isurus_smtp_message plain = {
        .from = "alice@example.org",
        .from_name = "Alice",
        .to = to,
        .to_count = 1U,
        .subject = "Plain hello",
        .text_body = "Hello plain world!"
    };
    assert(isurus_smtp_build_message(&plain, buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strstr(buf, "From: \"Alice\" <alice@example.org>\r\n") != NULL);
    assert(strstr(buf, "Content-Type: text/plain; charset=UTF-8\r\n") != NULL);
    assert(strstr(buf, "multipart/") == NULL);
    assert(strstr(buf, "Hello plain world!\r\n") != NULL);

    /* 2. multipart/alternative + base64 attachment (>76 base64 chars -> wraps!) */
    uint8_t bin_data[128];
    for (size_t i = 0U; i < sizeof(bin_data); i++) {
        bin_data[i] = (uint8_t)(i * 3U + 7U);
    }
    isurus_smtp_attachment att = {
        .filename = "data.bin",
        .content_type = "application/octet-stream",
        .data = bin_data,
        .data_len = sizeof(bin_data)
    };
    isurus_smtp_message rich = {
        .from = "alice@example.org",
        .from_name = "Alice Example",
        .to = to,
        .to_count = 2U,
        .subject = "Multipart test",
        .date = "Sat, 26 Dec 2026 14:40:00 +0700",
        .message_id = "<msg-46@isurus.dev>",
        .text_body = "Plain body\r\n",
        .html_body = "<p>HTML <b>body</b></p>\r\n",
        .attachments = &att,
        .attachment_count = 1U
    };
    assert(isurus_smtp_build_message(&rich, buf, sizeof(buf), &len) == ISURUS_SMTP_OK);
    assert(strstr(buf, "Content-Type: multipart/mixed; boundary=\"") != NULL);
    assert(strstr(buf, "Content-Type: multipart/alternative; boundary=\"") != NULL);
    assert(strstr(buf, "Content-Type: text/plain; charset=UTF-8\r\n") != NULL);
    assert(strstr(buf, "Content-Type: text/html; charset=UTF-8\r\n") != NULL);
    assert(strstr(buf, "Content-Disposition: attachment; filename=\"data.bin\"\r\n") != NULL);
    assert(strstr(buf, "Content-Transfer-Encoding: base64\r\n\r\n") != NULL);

    /* Extract base64 attachment payload and check 76-char line wrap + roundtrip */
    const char* b64_start = strstr(buf, "Content-Transfer-Encoding: base64\r\n\r\n");
    assert(b64_start != NULL);
    b64_start += strlen("Content-Transfer-Encoding: base64\r\n\r\n");
    const char* b64_end = strstr(b64_start, "\r\n--" ISURUS_SMTP_DEFAULT_BOUNDARY_MIXED "--");
    assert(b64_end != NULL);

    /* First wrapped line must be exactly 76 bytes before \r\n */
    const char* first_crlf = strstr(b64_start, "\r\n");
    assert(first_crlf != NULL && (size_t)(first_crlf - b64_start) == 76U);

    uint8_t decoded[256];
    size_t decoded_len = 0U;
    assert(isurus_smtp_base64_decode(b64_start, (size_t)(b64_end - b64_start), decoded, sizeof(decoded), &decoded_len) == ISURUS_SMTP_OK);
    assert(decoded_len == sizeof(bin_data));
    assert(memcmp(decoded, bin_data, sizeof(bin_data)) == 0);

    printf("[PASS] test_mime_builder\n");
}

static void test_dot_stuffing_roundtrip(void) {
    const char* original =
        ".leading dot line\r\n"
        "normal line\r\n"
        ".\r\n"
        "..double dot\r\n"
        "final line\r\n";
    char wire[512];
    char restored[512];
    size_t wire_len = 0U;
    size_t restored_len = 0U;

    assert(isurus_smtp_dot_stuff(original, strlen(original), wire, sizeof(wire), &wire_len) == ISURUS_SMTP_OK);
    assert(wire_len >= 5U);
    assert(memcmp(wire + wire_len - 5U, "\r\n.\r\n", 5U) == 0);
    assert(strstr(wire, "..leading dot line\r\n") == wire);
    assert(strstr(wire, "\r\n..\r\n") != NULL);
    assert(strstr(wire, "\r\n...double dot\r\n") != NULL);

    assert(isurus_smtp_dot_unstuff(wire, wire_len, restored, sizeof(restored), &restored_len) == ISURUS_SMTP_OK);
    assert(restored_len == strlen(original));
    assert(memcmp(restored, original, restored_len) == 0);

    /* Message without trailing CRLF gets CRLF + .\r\n appended */
    const char* no_crlf = "no trailing crlf";
    assert(isurus_smtp_dot_stuff(no_crlf, strlen(no_crlf), wire, sizeof(wire), &wire_len) == ISURUS_SMTP_OK);
    assert(strcmp(wire, "no trailing crlf\r\n.\r\n") == 0);

    printf("[PASS] test_dot_stuffing_roundtrip\n");
}

static void test_full_state_machine_session(void) {
    const char* rcpts[] = { "bob@example.org", "carol@example.org" };
    const char* msg = "From: <alice@example.org>\r\nSubject: Hi\r\n\r\n.dot line\r\n";

    isurus_smtp_client_config cfg = {
        .ehlo_domain = "client.isurus.dev",
        .use_starttls = true,
        .require_starttls = true,
        .auth_user = "alice",
        .auth_pass = "s3cr3t",
        .mail_from = "alice@example.org",
        .rcpt_to = rcpts,
        .rcpt_count = 2U,
        .message_bytes = msg,
        .message_len = strlen(msg)
    };

    isurus_smtp_client c;
    assert(isurus_smtp_client_init(&c, &cfg) == ISURUS_SMTP_OK);
    assert(c.state == ISURUS_SMTP_ST_WAIT_GREETING);

    char out[1024];
    size_t out_len = 0U;
    size_t consumed = 0U;

    /* Server greeting */
    const char* greet = "220 smtp.example.org ESMTP Ready\r\n";
    assert(isurus_smtp_client_feed_input(&c, greet, strlen(greet), &consumed) == ISURUS_SMTP_OK);
    assert(c.state == ISURUS_SMTP_ST_SEND_EHLO);

    /* EHLO */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "EHLO client.isurus.dev\r\n") == 0);

    const char* ehlo1 =
        "250-smtp.example.org\r\n"
        "250-SIZE 100000\r\n"
        "250-8BITMIME\r\n"
        "250 STARTTLS\r\n";
    assert(isurus_smtp_client_feed_input(&c, ehlo1, strlen(ehlo1), &consumed) == ISURUS_SMTP_OK);
    assert(c.state == ISURUS_SMTP_ST_SEND_STARTTLS);

    /* STARTTLS */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "STARTTLS\r\n") == 0);
    const char* ready_tls = "220 Ready to start TLS\r\n";
    assert(isurus_smtp_client_feed_input(&c, ready_tls, strlen(ready_tls), &consumed) == ISURUS_SMTP_OK);
    assert(c.state == ISURUS_SMTP_ST_TLS_HANDSHAKE);

    /* Simulated TLS upgrade complete -> re-EHLO */
    assert(isurus_smtp_client_tls_ready(&c) == ISURUS_SMTP_OK);
    assert(c.state == ISURUS_SMTP_ST_SEND_EHLO_TLS);
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "EHLO client.isurus.dev\r\n") == 0);

    const char* ehlo2 =
        "250-smtp.example.org\r\n"
        "250-SIZE 100000\r\n"
        "250-8BITMIME\r\n"
        "250 AUTH PLAIN LOGIN\r\n";
    assert(isurus_smtp_client_feed_input(&c, ehlo2, strlen(ehlo2), &consumed) == ISURUS_SMTP_OK);
    assert(c.state == ISURUS_SMTP_ST_SEND_AUTH_PLAIN);

    /* AUTH PLAIN */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "AUTH PLAIN AGFsaWNlAHMzY3IzdA==\r\n") == 0);
    const char* auth_ok = "235 2.7.0 Authentication successful\r\n";
    assert(isurus_smtp_client_feed_input(&c, auth_ok, strlen(auth_ok), &consumed) == ISURUS_SMTP_OK);
    assert(c.state == ISURUS_SMTP_ST_SEND_MAIL_FROM);

    /* MAIL FROM */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strncmp(out, "MAIL FROM:<alice@example.org> SIZE=", 35U) == 0);
    assert(strstr(out, "BODY=8BITMIME\r\n") != NULL);
    const char* ok250 = "250 2.1.0 Ok\r\n";
    assert(isurus_smtp_client_feed_input(&c, ok250, strlen(ok250), &consumed) == ISURUS_SMTP_OK);

    /* RCPT TO #1 & #2 */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "RCPT TO:<bob@example.org>\r\n") == 0);
    assert(isurus_smtp_client_feed_input(&c, ok250, strlen(ok250), &consumed) == ISURUS_SMTP_OK);

    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "RCPT TO:<carol@example.org>\r\n") == 0);
    assert(isurus_smtp_client_feed_input(&c, ok250, strlen(ok250), &consumed) == ISURUS_SMTP_OK);

    /* DATA */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "DATA\r\n") == 0);
    const char* go354 = "354 End data with <CR><LF>.<CR><LF>\r\n";
    assert(isurus_smtp_client_feed_input(&c, go354, strlen(go354), &consumed) == ISURUS_SMTP_OK);

    /* Dot-stuffed message body */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strstr(out, "..dot line\r\n.\r\n") != NULL);
    const char* queued = "250 2.0.0 Ok: queued as 12345\r\n";
    assert(isurus_smtp_client_feed_input(&c, queued, strlen(queued), &consumed) == ISURUS_SMTP_OK);

    /* QUIT */
    assert(isurus_smtp_client_next_output(&c, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    assert(strcmp(out, "QUIT\r\n") == 0);
    const char* bye = "221 2.0.0 Bye\r\n";
    assert(isurus_smtp_client_feed_input(&c, bye, strlen(bye), &consumed) == ISURUS_SMTP_OK);
    assert(isurus_smtp_client_is_done(&c));

    /* Negative path: require_starttls when server lacks STARTTLS */
    isurus_smtp_client c_err;
    assert(isurus_smtp_client_init(&c_err, &cfg) == ISURUS_SMTP_OK);
    assert(isurus_smtp_client_feed_input(&c_err, greet, strlen(greet), &consumed) == ISURUS_SMTP_OK);
    assert(isurus_smtp_client_next_output(&c_err, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    const char* no_tls = "250-smtp.example.org\r\n250 8BITMIME\r\n";
    assert(isurus_smtp_client_feed_input(&c_err, no_tls, strlen(no_tls), &consumed) == ISURUS_SMTP_ERR_PROTOCOL);
    assert(isurus_smtp_client_is_error(&c_err));

    /* Negative path: message exceeds advertised SIZE */
    isurus_smtp_client_config small_cfg = cfg;
    small_cfg.use_starttls = false;
    small_cfg.require_starttls = false;
    isurus_smtp_client c_sz;
    assert(isurus_smtp_client_init(&c_sz, &small_cfg) == ISURUS_SMTP_OK);
    assert(isurus_smtp_client_feed_input(&c_sz, greet, strlen(greet), &consumed) == ISURUS_SMTP_OK);
    assert(isurus_smtp_client_next_output(&c_sz, out, sizeof(out), &out_len) == ISURUS_SMTP_OK);
    const char* tiny_size = "250-smtp.example.org\r\n250 SIZE 10\r\n";
    assert(isurus_smtp_client_feed_input(&c_sz, tiny_size, strlen(tiny_size), &consumed) == ISURUS_SMTP_ERR_SIZE);
    assert(isurus_smtp_client_is_error(&c_sz));

    printf("[PASS] test_full_state_machine_session\n");
}

int main(void) {
    test_ehlo_multiline_and_caps();
    test_command_encoders_and_auth_plain();
    test_injection_rejection();
    test_mime_builder();
    test_dot_stuffing_roundtrip();
    test_full_state_machine_session();
    printf("ALL SMTP/MIME TESTS PASSED (isurus_rt.h co-included)\n");
    return 0;
}
