use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[path = "../src/cc.rs"]
mod cc;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "isurus_http2_tls_pool_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn c99_chunked_http2_and_tls_fail_closed_unit_tests() {
    let dir = temp_dir("c99_unit");
    let c_path = dir.join("test_http2_tls_rt.c");
    let exe = cc::exe_path(&dir.join("test_http2_tls_rt"));
    let runtime_h = repo_root()
        .join("runtime")
        .join("isurus_rt.h")
        .display()
        .to_string()
        .replace('\\', "/");

    let c_src = format!(
        r#"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "{runtime_h}"

static void test_chunked_decoder(void) {{
    char* out = NULL;
    size_t out_len = 0U;

    /* 1. Valid multi-chunk */
    const char* ok1 = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    assert(isurus_http_decode_chunked(ok1, strlen(ok1), &out, &out_len) == 0);
    assert(out != NULL);
    assert(out_len == 11U);
    assert(memcmp(out, "hello world", 11U) == 0);
    assert(out[11] == '\0');
    free(out);
    out = NULL;

    /* 2. Valid 0-length end */
    const char* ok2 = "0\r\n\r\n";
    assert(isurus_http_decode_chunked(ok2, strlen(ok2), &out, &out_len) == 0);
    assert(out != NULL);
    assert(out_len == 0U);
    assert(out[0] == '\0');
    free(out);
    out = NULL;

    /* 3. Valid chunk extension + trailer */
    const char* ok3 = "5;ext=1\r\nhello\r\n0\r\nX-Trailer: yes\r\n\r\n";
    assert(isurus_http_decode_chunked(ok3, strlen(ok3), &out, &out_len) == 0);
    assert(out_len == 5U && memcmp(out, "hello", 5U) == 0);
    free(out);
    out = NULL;

    /* 4. Reject malformed hex */
    const char* bad_hex = "ZZ\r\nhello\r\n0\r\n\r\n";
    assert(isurus_http_decode_chunked(bad_hex, strlen(bad_hex), &out, &out_len) == -1);

    /* 5. Reject integer overflow / oversized hex */
    const char* bad_ovf = "ffffffffffffffff\r\na\r\n0\r\n\r\n";
    assert(isurus_http_decode_chunked(bad_ovf, strlen(bad_ovf), &out, &out_len) == -1);

    /* 6. Reject truncated chunk */
    const char* bad_trunc = "5\r\nhel";
    assert(isurus_http_decode_chunked(bad_trunc, strlen(bad_trunc), &out, &out_len) == -1);

    /* 7. Reject missing CRLF after chunk payload */
    const char* bad_crlf = "5\r\nhelloXX0\r\n\r\n";
    assert(isurus_http_decode_chunked(bad_crlf, strlen(bad_crlf), &out, &out_len) == -1);

    /* 8. Reject missing 0-length terminator */
    const char* bad_noend = "5\r\nhello\r\n";
    assert(isurus_http_decode_chunked(bad_noend, strlen(bad_noend), &out, &out_len) == -1);

    /* 9. Reject trailing garbage after final 0\r\n\r\n */
    const char* bad_trail = "0\r\n\r\ngarbage";
    assert(isurus_http_decode_chunked(bad_trail, strlen(bad_trail), &out, &out_len) == -1);
}}

static void test_http2_frames(void) {{
    const uint8_t preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert(isurus_h2_is_preface(preface, 24U) == 1);
    assert(isurus_h2_is_preface(preface, 23U) == 0);
    assert(isurus_h2_is_preface((const uint8_t*)"GET / HTTP/1.1\r\n\r\n", 18U) == 0);
    assert(ISURUS_H2_MAX_CONCURRENT_STREAMS == 100U);

    isurus_h2_frame_hdr in_hdr;
    in_hdr.length = 16384U;
    in_hdr.type = ISURUS_H2_FRAME_HEADERS;
    in_hdr.flags = ISURUS_H2_FLAG_END_STREAM | ISURUS_H2_FLAG_END_HEADERS;
    in_hdr.stream_id = 0x80000007U; /* R-bit must be masked to 7 */

    uint8_t wire[ISURUS_H2_FRAME_HDR_LEN];
    assert(isurus_h2_encode_frame_hdr(wire, sizeof(wire), &in_hdr) == 0);

    isurus_h2_frame_hdr out_hdr;
    assert(isurus_h2_parse_frame_hdr(wire, sizeof(wire), ISURUS_H2_DEFAULT_MAX_FRAME_SIZE, &out_hdr) == 0);
    assert(out_hdr.length == 16384U);
    assert(out_hdr.type == ISURUS_H2_FRAME_HEADERS);
    assert(out_hdr.flags == (ISURUS_H2_FLAG_END_STREAM | ISURUS_H2_FLAG_END_HEADERS));
    assert(out_hdr.stream_id == 7U);

    /* Oversized frame (> 16384) must be rejected */
    in_hdr.length = 16385U;
    assert(isurus_h2_encode_frame_hdr(wire, sizeof(wire), &in_hdr) == 0);
    assert(isurus_h2_parse_frame_hdr(wire, sizeof(wire), ISURUS_H2_DEFAULT_MAX_FRAME_SIZE, &out_hdr) == -1);

    /* SETTINGS ACK */
    uint8_t ack[ISURUS_H2_FRAME_HDR_LEN];
    assert(isurus_h2_settings_ack(ack, sizeof(ack)) == 9);
    assert(isurus_h2_parse_frame_hdr(ack, sizeof(ack), ISURUS_H2_DEFAULT_MAX_FRAME_SIZE, &out_hdr) == 0);
    assert(out_hdr.length == 0U);
    assert(out_hdr.type == ISURUS_H2_FRAME_SETTINGS);
    assert(out_hdr.flags == ISURUS_H2_FLAG_ACK);
    assert(out_hdr.stream_id == 0U);
}}

static void test_binary_safe_http_format_and_tls_fail_closed(void) {{
    const char bin_body[4] = {{ 'a', '\0', 'b', 'c' }};
    size_t wire_len = 0U;
    isurus_str wire = isurus_http_format_response_len(200, "application/octet-stream", bin_body, 4U, &wire_len);
    assert(wire != NULL);
    assert(wire_len > 4U);
    assert(memcmp(wire + wire_len - 4U, bin_body, 4U) == 0);

    /* Default TLS shim without OpenSSL fails closed */
    assert(isurus_tls_connect("example.com", 443, true, 772) == 0);
    assert(isurus_tls_close(0) == -1);
    assert(isurus_tls_send(0, "hi") == -1);
    assert(isurus_tls_verify_status(0) == -1);
    assert(isurus_tls_set_psk_len(0, 32) == -1);
    isurus_str empty = isurus_tls_recv(0, 64);
    assert(empty != NULL && empty[0] == '\0');
}}

int main(void) {{
    test_chunked_decoder();
    test_http2_frames();
    test_binary_safe_http_format_and_tls_fail_closed();
    printf("ALL C99 http2_tls_pool unit tests PASSED\n");
    return 0;
}}
"#
    );

    fs::write(&c_path, c_src).unwrap();
    cc::compile_c(&c_path, &exe, cc::OptLevel::O1).expect("compile C99 unit test");
    let out = Command::new(&exe).output().expect("run C99 unit test");
    assert!(
        out.status.success(),
        "C99 unit test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c99_tls_mock_loopback_shim_compiles_and_passes() {
    let dir = temp_dir("c99_tls_mock");
    let c_path = dir.join("test_tls_mock.c");
    let exe = cc::exe_path(&dir.join("test_tls_mock"));
    let runtime_h = repo_root()
        .join("runtime")
        .join("isurus_rt.h")
        .display()
        .to_string()
        .replace('\\', "/");

    let c_src = format!(
        r#"
#define ISURUS_TLS_MOCK_LOOPBACK 1
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "{runtime_h}"

int main(void) {{
    /* Remote host still fails closed even in mock mode */
    assert(isurus_tls_connect("evil.example", 443, true, 772) == 0);

    /* Loopback mock session succeeds */
    int64_t sess = isurus_tls_connect("127.0.0.1", 8443, true, 772);
    assert(sess != 0);
    assert(isurus_tls_verify_status(sess) == 0);
    assert(isurus_tls_set_psk_len(sess, 32) == 0);
    assert(isurus_tls_set_psk_len(sess, 16) == -1);
    assert(isurus_tls_send(sess, "PING") == 4);
    isurus_str got = isurus_tls_recv(sess, 16);
    assert(strcmp(got, "PING") == 0);
    assert(isurus_tls_close(sess) == 0);
    printf("ALL C99 tls mock loopback tests PASSED\n");
    return 0;
}}
"#
    );

    fs::write(&c_path, c_src).unwrap();
    cc::compile_c(&c_path, &exe, cc::OptLevel::O1).expect("compile C99 TLS mock test");
    let out = Command::new(&exe).output().expect("run C99 TLS mock test");
    assert!(
        out.status.success(),
        "C99 TLS mock test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backend_stack_kit_check_test_and_run() {
    let kit_dir = repo_root().join("examples").join("backend_stack_kit");
    let manifest = kit_dir.join("isurus.toml");
    let main_isr = kit_dir.join("main.isr");

    let chk = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .expect("run isurus check");
    assert!(
        chk.status.success(),
        "isurus check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );

    let tst = Command::new(isurus_bin())
        .args(["test", "--manifest", manifest.to_str().unwrap()])
        .output()
        .expect("run isurus test");
    assert!(
        tst.status.success(),
        "isurus test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&tst.stdout),
        String::from_utf8_lossy(&tst.stderr)
    );

    let run = Command::new(isurus_bin())
        .args(["run", "--manifest", manifest.to_str().unwrap(), main_isr.to_str().unwrap()])
        .output()
        .expect("run isurus run");
    assert!(
        run.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout).replace("\r\n", "\n");
    assert!(stdout.contains("api_token=[REDACTED]"), "stdout:\n{stdout}");
    assert!(stdout.contains("200\n"), "stdout:\n{stdout}");
}
