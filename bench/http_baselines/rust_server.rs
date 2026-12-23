use std::env;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process;

const DEFAULT_PORT: u16 = 8080;
const MAX_REQ_BUF: usize = 4096;

const RESP_HEALTH: &[u8] = b"HTTP/1.1 200 OK\r\n\
Content-Type: application/json\r\n\
Content-Length: 15\r\n\
Connection: close\r\n\
\r\n\
{\"status\":\"ok\"}";

const RESP_JSON: &[u8] = b"HTTP/1.1 200 OK\r\n\
Content-Type: application/json\r\n\
Content-Length: 29\r\n\
Connection: close\r\n\
\r\n\
{\"status\":\"ok\",\"msg\":\"hello\"}";

const RESP_404: &[u8] = b"HTTP/1.1 404 Not Found\r\n\
Content-Type: text/plain\r\n\
Content-Length: 9\r\n\
Connection: close\r\n\
\r\n\
Not Found";

fn write_all_retry(stream: &mut TcpStream, data: &[u8]) {
    let mut sent = 0;
    while sent < data.len() {
        match stream.write(&data[sent..]) {
            Ok(0) => break,
            Ok(n) => sent += n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn read_request(stream: &mut TcpStream, buf: &mut [u8]) -> usize {
    let mut total = 0;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n")
                    || buf[..total].windows(2).any(|w| w == b"\n\n")
                {
                    break;
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return 0,
        }
    }
    total
}

fn handle_client(mut stream: TcpStream) {
    let mut buf = [0u8; MAX_REQ_BUF];
    let n = read_request(&mut stream, &mut buf);
    if n == 0 {
        return;
    }

    let req = match std::str::from_utf8(&buf[..n]) {
        Ok(s) => s,
        Err(_) => {
            write_all_retry(&mut stream, RESP_404);
            return;
        }
    };

    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split(' ');
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let resp = if method == "GET" {
        match path {
            "/health" => RESP_HEALTH,
            "/json" => RESP_JSON,
            _ => RESP_404,
        }
    } else {
        RESP_404
    };

    write_all_retry(&mut stream, resp);
}

fn parse_port() -> u16 {
    let raw = env::args().nth(1).or_else(|| env::var("PORT").ok());
    match raw {
        None => DEFAULT_PORT,
        Some(s) => match s.parse::<u16>() {
            Ok(p) if p >= 1 => p,
            _ => {
                eprintln!("invalid port");
                process::exit(1);
            }
        },
    }
}

fn main() {
    let port = parse_port();
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind failed: {}", e);
            process::exit(1);
        }
    };

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => handle_client(stream),
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("accept failed: {}", e);
                break;
            }
        }
    }
}
