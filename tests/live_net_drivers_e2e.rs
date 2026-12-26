use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isurus_live_net_e2e_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write .isr fixture");
        path
    }

    fn build_and_run(&self, src_path: &PathBuf) -> std::process::Output {
        let bin_path = self.dir.join("app_bin");
        let build_out = Command::new(isurus_bin())
            .arg("build")
            .arg(src_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .expect("invoke isurus build");
        assert!(
            build_out.status.success(),
            "isurus build failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&build_out.stdout),
            String::from_utf8_lossy(&build_out.stderr)
        );
        Command::new(&bin_path)
            .output()
            .expect("run compiled binary")
    }
}

impl Drop for TempCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn pg_send_msg(stream: &mut impl Write, mtype: u8, payload: &[u8]) {
    let mut hdr = [0u8; 5];
    hdr[0] = mtype;
    let len = (payload.len() + 4) as u32;
    hdr[1..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).unwrap();
    }
}

fn spawn_mock_pg() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept pg client");
        let mut len_buf = [0u8; 4];
        sock.read_exact(&mut len_buf).unwrap();
        let startup_len = u32::from_be_bytes(len_buf) as usize;
        let mut rest = vec![0u8; startup_len.saturating_sub(4)];
        sock.read_exact(&mut rest).unwrap();

        // AuthOk ('R', int32 0)
        pg_send_msg(&mut sock, b'R', &0u32.to_be_bytes());
        // ReadyForQuery ('Z', 'I')
        pg_send_msg(&mut sock, b'Z', b"I");
        sock.flush().unwrap();

        // Read SimpleQuery ('Q')
        let mut qhdr = [0u8; 5];
        sock.read_exact(&mut qhdr).unwrap();
        assert_eq!(qhdr[0], b'Q');
        let qlen = u32::from_be_bytes([qhdr[1], qhdr[2], qhdr[3], qhdr[4]]) as usize;
        let mut qbody = vec![0u8; qlen.saturating_sub(4)];
        sock.read_exact(&mut qbody).unwrap();

        // RowDescription ('T'): 2 cols: id, name
        let mut td = Vec::new();
        td.extend_from_slice(&2u16.to_be_bytes());
        for name in [b"id\0".as_slice(), b"name\0".as_slice()] {
            td.extend_from_slice(name);
            td.extend_from_slice(&[0u8; 18]);
        }
        pg_send_msg(&mut sock, b'T', &td);

        // DataRow ('D'): "42", "isurus"
        let mut dr = Vec::new();
        dr.extend_from_slice(&2u16.to_be_bytes());
        for val in [b"42".as_slice(), b"isurus".as_slice()] {
            dr.extend_from_slice(&(val.len() as u32).to_be_bytes());
            dr.extend_from_slice(val);
        }
        pg_send_msg(&mut sock, b'D', &dr);

        // CommandComplete ('C') + ReadyForQuery ('Z')
        pg_send_msg(&mut sock, b'C', b"SELECT 1\0");
        pg_send_msg(&mut sock, b'Z', b"I");
        sock.flush().unwrap();

        // Expect Terminate ('X')
        let mut xhdr = [0u8; 5];
        let _ = sock.read_exact(&mut xhdr);
    });
    (port, handle)
}

fn read_resp_argv(reader: &mut BufReader<std::net::TcpStream>) -> Option<Vec<String>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).ok()?;
    if n == 0 || !line.starts_with('*') {
        return None;
    }
    let argc: usize = line[1..].trim().parse().ok()?;
    let mut argv = Vec::with_capacity(argc);
    for _ in 0..argc {
        line.clear();
        reader.read_line(&mut line).ok()?;
        let blen: usize = line[1..].trim().parse().ok()?;
        let mut buf = vec![0u8; blen];
        reader.read_exact(&mut buf).ok()?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).ok()?;
        argv.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Some(argv)
}

fn spawn_mock_redis(expected_cmds: usize) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock redis");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut store = std::collections::HashMap::<String, String>::new();
        let mut counter: i64 = 0;
        for _ in 0..expected_cmds {
            let (sock, _) = listener.accept().expect("accept redis client");
            let mut write_sock = sock.try_clone().unwrap();
            let mut reader = BufReader::new(sock);
            if let Some(argv) = read_resp_argv(&mut reader) {
                let cmd = argv.first().map(|s| s.to_ascii_uppercase()).unwrap_or_default();
                match cmd.as_str() {
                    "PING" => write_sock.write_all(b"+PONG\r\n").unwrap(),
                    "SET" if argv.len() >= 3 => {
                        store.insert(argv[1].clone(), argv[2].clone());
                        write_sock.write_all(b"+OK\r\n").unwrap();
                    }
                    "GET" if argv.len() >= 2 => {
                        if let Some(v) = store.get(&argv[1]) {
                            let resp = format!("${}\r\n{}\r\n", v.len(), v);
                            write_sock.write_all(resp.as_bytes()).unwrap();
                        } else {
                            write_sock.write_all(b"$-1\r\n").unwrap();
                        }
                    }
                    "INCR" => {
                        counter += 1;
                        let resp = format!(":{}\r\n", counter);
                        write_sock.write_all(resp.as_bytes()).unwrap();
                    }
                    _ => write_sock.write_all(b"-ERR unknown command\r\n").unwrap(),
                }
                write_sock.flush().unwrap();
            }
        }
    });
    (port, handle)
}

fn spawn_mock_http(expected_reqs: usize) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..expected_reqs {
            let (mut sock, _) = listener.accept().expect("accept http client");
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("GET /chunked ") {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n{\"ok\":tr\r\n3\r\nue}\r\n0\r\n\r\n";
                sock.write_all(resp.as_bytes()).unwrap();
            } else if req.starts_with("POST /api/orders ") {
                let body = "{\"status\":\"created\"}";
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).unwrap();
            } else {
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
                sock.write_all(resp.as_bytes()).unwrap();
            }
            sock.flush().unwrap();
        }
    });
    (port, handle)
}

#[test]
fn capability_error_when_uses_net_omitted() {
    let case = TempCase::new("missing_net_cap");
    let src = case.write_file(
        "missing_cap.isr",
        r#"mod missing_cap

fn main() uses [IO] {
    let r = pg_query("127.0.0.1", 5432, "postgres", "app", "SELECT 1")
    print(r.unwrap_or("err"))
}
"#,
    );
    let out = Command::new(isurus_bin())
        .arg("check")
        .arg(&src)
        .output()
        .expect("invoke isurus check");
    assert!(
        !out.status.success(),
        "expected capability error when uses [Net] is omitted"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("Net") || combined.contains("E210") || combined.contains("capability"),
        "expected missing Net capability diagnostic, got:\n{combined}"
    );
}

#[test]
fn live_pg_query_e2e() {
    let (pg_port, pg_th) = spawn_mock_pg();
    let case = TempCase::new("pg_live");
    let src = case.write_file(
        "pg_live.isr",
        &format!(
            r#"mod pg_live

fn run() -> res[str, str] uses [Net] {{
    let rows = pg_query("127.0.0.1", {pg_port}, "isurus", "appdb", "SELECT id, name FROM tools")?
    return Ok(rows)
}}

fn main() uses [Net, IO] {{
    let out = run()
    print(out.unwrap_or("ERR"))
}}
"#
        ),
    );
    let out = case.build_and_run(&src);
    pg_th.join().expect("mock pg thread");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(stdout, r#"[{"id":"42","name":"isurus"}]"#);
}

#[test]
fn live_redis_cmd_e2e() {
    let (redis_port, redis_th) = spawn_mock_redis(4);
    let case = TempCase::new("redis_live");
    let src = case.write_file(
        "redis_live.isr",
        &format!(
            r#"mod redis_live

fn main() uses [Net, IO] {{
    let p = redis_cmd("127.0.0.1", {redis_port}, "PING", "", "")
    print(p.unwrap_or("ERR"))
    let s = redis_cmd("127.0.0.1", {redis_port}, "SET", "lang", "isurus")
    print(s.unwrap_or("ERR"))
    let g = redis_cmd("127.0.0.1", {redis_port}, "GET", "lang", "")
    print(g.unwrap_or("ERR"))
    let c = redis_cmd("127.0.0.1", {redis_port}, "INCR", "hits", "")
    print(c.unwrap_or("ERR"))
}}
"#
        ),
    );
    let out = case.build_and_run(&src);
    redis_th.join().expect("mock redis thread");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert_eq!(stdout, "PONG\nOK\nisurus\n1\n");
}

#[test]
fn live_http_request_and_crlf_guard_e2e() {
    let (http_port, http_th) = spawn_mock_http(2);
    let case = TempCase::new("http_live");
    let src = case.write_file(
        "http_live.isr",
        &format!(
            r#"mod http_live

fn main() uses [Net, IO] {{
    let chunked = http_live_request("127.0.0.1", {http_port}, "GET", "/chunked", "")
    print(chunked.unwrap_or("ERR"))
    let posted = http_live_post_json("127.0.0.1", {http_port}, "/api/orders", "{{\"qty\":2}}")
    print(posted.unwrap_or("ERR"))
    let bad = http_live_request("127.0.0.1", {http_port}, "GET", "/bad\r\nX-Inject: 1", "")
    if bad.is_ok() {{
        print("UNEXPECTED_OK")
    }} else {{
        print("CRLF_BLOCKED")
    }}
}}
"#
        ),
    );
    let out = case.build_and_run(&src);
    http_th.join().expect("mock http thread");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert_eq!(stdout, "{\"ok\":true}\n{\"status\":\"created\"}\nCRLF_BLOCKED\n");
}
