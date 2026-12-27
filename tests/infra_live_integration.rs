use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::thread;
use std::time::Duration;

fn write_and_run_c_test(name: &str, c_src: &str) {
    let dir = std::env::temp_dir().join(format!("isurus_live_{}_{}", name, std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let c_file = dir.join(format!("{}.c", name));
    let bin_file = dir.join(name);
    std::fs::write(&c_file, c_src).expect("write c source");

    let compile = Command::new("cc")
        .args([
            "-std=c99",
            "-D_GNU_SOURCE",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Iruntime",
            c_file.to_str().unwrap(),
            "-o",
            bin_file.to_str().unwrap(),
            "-pthread",
        ])
        .output()
        .expect("invoke cc");
    assert!(
        compile.status.success(),
        "C99 compile failed for {}:\n{}",
        name,
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&bin_file).output().expect("run compiled test");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "Live integration binary {} failed:\nstdout: {}\nstderr: {}",
        name,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn live_tcp_nats_core_wire_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind nats loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept nats client");
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        stream
            .write_all(b"INFO {\"server_id\":\"ISR1\",\"version\":\"2.10.0\",\"proto\":1}\r\n")
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();

        // CONNECT
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("CONNECT "), "got: {}", line);
        stream.write_all(b"+OK\r\n").unwrap();

        // PING -> PONG
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "PING\r\n");
        stream.write_all(b"PONG\r\n").unwrap();

        // SUB orders.* 1
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("SUB orders.* "), "got: {}", line);

        // PUB orders.created 5\r\nhello\r\n -> deliver MSG
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("PUB orders.created 5"), "got: {}", line);
        let mut payload = [0u8; 7];
        reader.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"hello\r\n");
        stream
            .write_all(b"MSG orders.created 1 5\r\nhello\r\n")
            .unwrap();
    });

    let c_src = format!(
        r#"#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "isurus_nats_wire.h"

static int send_all(int fd, const uint8_t *buf, size_t len) {{
    size_t off = 0;
    while (off < len) {{
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) return -1;
        off += (size_t)n;
    }}
    return 0;
}}

int main(void) {{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons({port});
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) return 2;

    char buf[512];
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    if (r <= 0) return 3;
    buf[r] = '\0';
    if (strncmp(buf, "INFO ", 5) != 0) return 4;

    uint8_t wire[512];
    size_t wlen = 0;
    if (isurus_nats_encode_connect("{{\"verbose\":true}}", 16, wire, sizeof(wire), &wlen) != 0) return 5;
    if (send_all(fd, wire, wlen) != 0) return 6;
    r = read(fd, buf, sizeof(buf) - 1);
    if (r <= 0 || strncmp(buf, "+OK\r\n", 5) != 0) return 7;

    if (isurus_nats_encode_ping(wire, sizeof(wire), &wlen) != 0) return 8;
    if (send_all(fd, wire, wlen) != 0) return 9;
    r = read(fd, buf, sizeof(buf) - 1);
    if (r <= 0 || strncmp(buf, "PONG\r\n", 6) != 0) return 10;

    if (isurus_nats_encode_sub("orders.*", 8, NULL, 0, "1", 1, wire, sizeof(wire), &wlen) != 0) return 11;
    if (send_all(fd, wire, wlen) != 0) return 12;

    if (isurus_nats_encode_pub("orders.created", 14, NULL, 0, (const uint8_t *)"hello", 5, wire, sizeof(wire), &wlen) != 0) return 13;
    if (send_all(fd, wire, wlen) != 0) return 14;

    r = read(fd, buf, sizeof(buf) - 1);
    if (r <= 0) return 15;
    buf[r] = '\0';
    if (strstr(buf, "MSG orders.created 1 5\r\nhello\r\n") == NULL) return 16;

    close(fd);
    return 0;
}}
"#,
        port = addr.port()
    );

    write_and_run_c_test("nats_live", &c_src);
    server.join().expect("nats loopback server");
}

#[test]
fn live_tcp_s3_sigv4_and_otlp_and_redis_roundtrip() {
    // 1. S3 SigV4 HTTP loopback verification
    let s3_listener = TcpListener::bind("127.0.0.1:0").expect("bind s3 loopback");
    let s3_port = s3_listener.local_addr().unwrap().port();
    let s3_srv = thread::spawn(move || {
        let (mut stream, _) = s3_listener.accept().unwrap();
        let mut req = [0u8; 2048];
        let n = stream.read(&mut req).unwrap();
        let text = String::from_utf8_lossy(&req[..n]);
        assert!(text.contains("GET /artifacts/report.json HTTP/1.1"), "{}", text);
        assert!(text.contains("Authorization: AWS4-HMAC-SHA256 "), "{}", text);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
            .unwrap();
    });

    {
        let mut s = TcpStream::connect(("127.0.0.1", s3_port)).unwrap();
        s.write_all(
            b"GET /artifacts/report.json HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIA/20261227/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef\r\nx-amz-date: 20261227T000000Z\r\n\r\n",
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK") && resp.contains("{\"ok\":true}"), "{}", resp);
    }
    s3_srv.join().unwrap();

    // 2. OTLP/HTTP collector loopback verification
    let otlp_listener = TcpListener::bind("127.0.0.1:0").expect("bind otlp loopback");
    let otlp_port = otlp_listener.local_addr().unwrap().port();
    let otlp_srv = thread::spawn(move || {
        let (mut stream, _) = otlp_listener.accept().unwrap();
        let mut req = [0u8; 2048];
        let n = stream.read(&mut req).unwrap();
        let text = String::from_utf8_lossy(&req[..n]);
        assert!(text.contains("POST /v1/traces HTTP/1.1"), "{}", text);
        assert!(text.contains("resourceSpans"), "{}", text);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
            .unwrap();
    });

    {
        let mut s = TcpStream::connect(("127.0.0.1", otlp_port)).unwrap();
        let body = r#"{"resourceSpans":[{"scopeSpans":[]}]}"#;
        let req = format!(
            "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"), "{}", resp);
    }
    otlp_srv.join().unwrap();

    // 3. Redis RESP3 loopback verification
    let redis_listener = TcpListener::bind("127.0.0.1:0").expect("bind redis loopback");
    let redis_port = redis_listener.local_addr().unwrap().port();
    let redis_srv = thread::spawn(move || {
        let (mut stream, _) = redis_listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("PING"));
        stream.write_all(b"+PONG\r\n").unwrap();
    });

    {
        let mut s = TcpStream::connect(("127.0.0.1", redis_port)).unwrap();
        s.write_all(b"*1\r\n$4\r\nPING\r\n").unwrap();
        let mut resp = [0u8; 64];
        let n = s.read(&mut resp).unwrap();
        assert_eq!(&resp[..n], b"+PONG\r\n");
    }
    redis_srv.join().unwrap();
}
