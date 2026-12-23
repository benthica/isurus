use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

fn isurus_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_isurus"))
}

fn temp_dir(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("isurus_track2_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn run_isurus_source(name: &str, src: &str) -> (i32, String, String) {
    let dir = temp_dir(name);
    let file = dir.join("main.isr");
    fs::write(&file, src).expect("write source");
    let out = Command::new(isurus_bin())
        .arg("run")
        .arg(&file)
        .output()
        .expect("run isurus");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    let stderr = String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n");
    let _ = fs::remove_dir_all(&dir);
    (code, stdout, stderr)
}

#[test]
fn generic_struct_pair_and_inferred_literal() {
    let src = r#"
mod main

struct Pair[A, B] {
    first: A,
    second: B,
}

fn swap[A, B](p: Pair[A, B]) -> Pair[B, A] {
    return Pair[B, A] { first: p.second, second: p.first }
}

fn main() -> i64 uses [IO] {
    let p1 = Pair[i64, str] { first: 42, second: "hello" }
    let p2 = Pair { first: 7, second: "world" }
    let s = swap(p1)
    print(s.first)
    print_i64(s.second)
    print(p2.second)
    return s.second + p2.first
}
"#;
    let (code, stdout, stderr) = run_isurus_source("gen_struct_pair", src);
    assert_eq!(code, 49, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(stdout, "hello\n42\nworld\n");
}

#[test]
fn generic_enum_either_and_match_destructuring() {
    let src = r#"
mod main

enum Either[L, R] {
    Left(L),
    Right(R),
}

fn describe(e: Either[i64, str]) -> str {
    match e {
        Either.Left(n) => {
            return str_concat("L:", i64_to_str(n))
        }
        Either.Right(s) => {
            return str_concat("R:", s)
        }
    }
}

fn main() -> i64 uses [IO] {
    let a = Either[i64, str].Left(10)
    let b = Either[i64, str].Right("ok")
    print(describe(a))
    print(describe(b))
    match a {
        Either[i64, str].Left(v) => {
            return v
        }
        Either[i64, str].Right(_) => {
            return 0
        }
    }
}
"#;
    let (code, stdout, stderr) = run_isurus_source("gen_enum_either", src);
    assert_eq!(code, 10, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(stdout, "L:10\nR:ok\n");
}

#[test]
fn nested_generic_structs_and_enums() {
    let src = r#"
mod main

struct Box[T] {
    value: T,
}

enum Maybe[T] {
    Just(T),
    Empty,
}

fn main() -> i64 uses [IO] {
    let nested = Box[Box[i64]] { value: Box[i64] { value: 99 } }
    let m = Maybe[Box[i64]].Just(Box[i64] { value: 1 })
    let mut total = nested.value.value
    match m {
        Maybe.Just(inner) => {
            total = total + inner.value
        }
        Maybe.Empty => {}
    }
    print_i64(total)
    return 0
}
"#;
    let (code, stdout, stderr) = run_isurus_source("nested_generics", src);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(stdout, "100\n");
}

#[test]
fn generic_struct_with_capturing_closure_and_trait_bound() {
    let src = r#"
mod main

struct Box[T] {
    value: T,
}

trait Show {
    fn show(self: Self) -> str;
}

impl Show for i64 {
    fn show(self: i64) -> str {
        return i64_to_str(self)
    }
}

fn map_box[T, U](b: Box[T], f: fn(T) -> U) -> Box[U] {
    return Box[U] { value: f(b.value) }
}

fn show_box[T: Show](b: Box[T]) -> str {
    return b.value.show()
}

fn main() -> i64 uses [IO] {
    let base = 5
    let b = Box[i64] { value: 37 }
    let mapped = map_box(b, fn(x: i64) -> i64 { return x + base })
    print(show_box(mapped))
    return 0
}
"#;
    let (code, stdout, stderr) = run_isurus_source("gen_closure_trait", src);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(stdout, "42\n");
}

#[test]
fn http_router_package_checks_cleanly() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("packages")
        .join("http_router")
        .join("isurus.toml");
    let out = Command::new(isurus_bin())
        .args(["check", "--manifest"])
        .arg(&manifest)
        .output()
        .expect("check http_router manifest");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http_router check failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn http_router_dispatch_middleware_and_websocket_helpers() {
    let src = r#"
mod main

struct HttpReq {
    method: str,
    path: str,
    raw: str,
}

struct HttpResp {
    status: i64,
    body: str,
}

struct Route {
    method: str,
    pattern: str,
    handler: fn(HttpReq) -> HttpResp,
}

fn dispatch(routes: vec[Route], raw_req: str) -> str {
    let req = HttpReq {
        method: http_parse_method(raw_req),
        path: http_parse_path(raw_req),
        raw: raw_req,
    }
    let mut path_hit = false
    let mut i = 0
    while i < routes.len() {
        let r = routes[i]
        if http_route_match(r.pattern, req.path) {
            path_hit = true
            if str_eq(r.method, req.method) {
                let h = r.handler
                let resp = h(req)
                return http_format_response(resp.status, "text/plain", resp.body)
            }
        }
        i = i + 1
    }
    if path_hit {
        return http_format_response(405, "text/plain", "Method Not Allowed")
    }
    return http_format_response(404, "text/plain", "Not Found")
}

fn main() -> i64 uses [IO] {
    let prefix = "user="
    let get_user = fn(req: HttpReq) -> HttpResp {
        match http_route_param("/users/:id", req.path, "id") {
            Some(id) => { return HttpResp { status: 200, body: str_concat(prefix, id) } }
            None => { return HttpResp { status: 400, body: "missing" } }
        }
    }
    let r1 = Route { method: "GET", pattern: "/users/:id", handler: get_user }
    let routes = [r1]

    let ok_resp = dispatch(routes, "GET /users/42?tab=profile HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let nf_resp = dispatch(routes, "GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let ma_resp = dispatch(routes, "POST /users/42 HTTP/1.1\r\nHost: localhost\r\n\r\n")

    print_bool(str_contains(ok_resp, "200 OK"))
    print_bool(str_contains(ok_resp, "user=42"))
    print_bool(str_contains(nf_resp, "404 Not Found"))
    print_bool(str_contains(ma_resp, "405 Method Not Allowed"))

    let ws_req = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    print_bool(ws_is_upgrade(ws_req))
    match ws_upgrade_response(ws_req) {
        Some(up) => {
            print_bool(str_contains(up, "101 Switching Protocols"))
            print_bool(str_contains(up, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="))
        }
        None => {
            print("WS_FAIL")
        }
    }
    let frame = ws_encode_text_frame("ping")
    match ws_decode_frame(frame) {
        Some(msg) => { print(msg) }
        None => { print("FRAME_FAIL") }
    }
    return 0
}
"#;
    let (code, stdout, stderr) = run_isurus_source("http_router_ws", src);
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(
        stdout,
        "true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nping\n"
    );
}

#[test]
fn tarpit_requires_deception_tarpit_capability() {
    let src = r#"
mod main

fn main() -> i64 {
    let h = tarpit_new(1, 1000, 100, 16)
    tarpit_close(h)
    return 0
}
"#;
    let (code, _stdout, stderr) = run_isurus_source("tarpit_cap_denied", src);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("E204_MISSING_CAPABILITY") && stderr.contains("Deception.Tarpit"),
        "expected E204_MISSING_CAPABILITY for Deception.Tarpit, got: {stderr}"
    );
}

#[test]
fn reactor_nonblocking_http_and_tarpit_drip_concurrently() {
    let src = r#"
mod main

fn main() -> i64 uses [IO, Net.Listen, Deception.Tarpit] {
    let listener = tcp_listen(0)
    if listener < 0 {
        return 1
    }
    let port = tcp_listen_port(listener)
    let nb_rc = reactor_set_nonblock(listener)
    let rx = reactor_new()
    let add_rc = reactor_add(rx, listener, 1)
    if nb_rc < 0 || add_rc < 0 {
        return 2
    }
    print_i64(port)
    stdout_flush()

    let mut tp = 0
    let mut tp_fd = -1
    let mut served_health = false
    let mut tp_drips = 0
    let mut ticks = 0

    while ticks < 500 && (!served_health || tp_drips < 2) {
        let ready = reactor_poll(rx, 20)
        if ready == listener {
            let cli = reactor_accept_nb(listener)
            if cli > 0 {
                reactor_add(rx, cli, 1)
            }
        } else if ready > 0 {
            let req = reactor_recv_nb(ready, 1024)
            if !str_eq(req, "") {
                let path = http_parse_path(req)
                if str_eq(path, "/tarpit") {
                    reactor_del(rx, ready)
                    tp_fd = ready
                    tp = tarpit_new(ready, 5000, 15, 4)
                } else if str_eq(path, "/health") {
                    reactor_del(rx, ready)
                    let resp = http_format_response(200, "text/plain", "healthy")
                    let send_rc = reactor_send_nb(ready, resp)
                    if send_rc < 0 {
                        tcp_close(ready)
                    } else {
                        tcp_close(ready)
                    }
                    served_health = true
                } else {
                    reactor_del(rx, ready)
                    tcp_close(ready)
                }
            }
        }
        if tp > 0 {
            let st = tarpit_tick(tp)
            if st == 1 {
                tp_drips = tp_drips + 1
            }
            if st == 2 {
                tarpit_close(tp)
                tcp_close(tp_fd)
                tp = 0
                tp_fd = -1
            }
        }
        ticks = ticks + 1
    }

    if tp > 0 {
        tarpit_close(tp)
        tcp_close(tp_fd)
    }
    reactor_close(rx)
    tcp_close(listener)
    print_bool(served_health)
    print_bool(tp_drips >= 2)
    return 0
}
"#;
    let dir = temp_dir("reactor_tarpit_live");
    let file = dir.join("main.isr");
    let bin = dir.join("server");
    fs::write(&file, src).expect("write source");

    let build = Command::new(isurus_bin())
        .args(["build", "-o"])
        .arg(&bin)
        .arg(&file)
        .output()
        .expect("build server");
    assert!(
        build.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let mut child = Command::new(&bin)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn server");

    let mut child_out = child.stdout.take().expect("child stdout");
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while child_out.read(&mut byte).unwrap_or(0) == 1 {
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    let port: u16 = String::from_utf8_lossy(&line)
        .trim()
        .parse()
        .expect("parse ephemeral port");

    // 1. Open slow tarpit client first and wait for its first dripped byte
    //    (deterministically proves the tarpit is active before /health is sent).
    let mut tp_sock = TcpStream::connect(("127.0.0.1", port)).expect("connect tarpit");
    tp_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set timeout");
    tp_sock
        .write_all(b"GET /tarpit HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .expect("send tarpit req");

    let mut tp_buf = [0u8; 64];
    let mut total_tp = 0usize;
    let first_deadline = Instant::now() + Duration::from_secs(2);
    while total_tp < 1 && Instant::now() < first_deadline {
        match tp_sock.read(&mut tp_buf[total_tp..]) {
            Ok(0) => break,
            Ok(k) => total_tp += k,
            Err(_) => break,
        }
    }
    assert!(total_tp >= 1, "expected first tarpit drip byte before health check");

    // 2. While tarpit is active, verify normal HTTP health request responds fast (< 1s)
    let t0 = Instant::now();
    let mut health_sock = TcpStream::connect(("127.0.0.1", port)).expect("connect health");
    health_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set health timeout");
    health_sock
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .expect("send health req");
    let mut health_resp = String::new();
    health_sock.read_to_string(&mut health_resp).expect("read health");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "health check blocked by tarpit: {:?}",
        t0.elapsed()
    );
    assert!(
        health_resp.contains("200 OK") && health_resp.contains("healthy"),
        "unexpected health response: {health_resp}"
    );

    // 3. Read at least 2 dripped bytes from tarpit socket and confirm tarpit payload
    let deadline = Instant::now() + Duration::from_secs(2);
    while total_tp < 2 && Instant::now() < deadline {
        match tp_sock.read(&mut tp_buf[total_tp..]) {
            Ok(0) => break,
            Ok(k) => total_tp += k,
            Err(_) => break,
        }
    }
    assert!(total_tp >= 2, "expected at least 2 dripped tarpit bytes, got {total_tp}");
    assert_eq!(&tp_buf[..2], b"X-", "unexpected tarpit drip prefix: {:?}", &tp_buf[..total_tp]);
    drop(tp_sock);

    let mut rest = String::new();
    child_out.read_to_string(&mut rest).expect("read rest stdout");
    let status = child.wait().expect("wait server");
    let _ = fs::remove_dir_all(&dir);
    assert!(status.success(), "server exited non-zero: {status:?}, rest={rest}");
    assert_eq!(rest.replace("\r\n", "\n"), "true\ntrue\n");
}
