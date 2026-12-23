use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::env;
use std::process;
use tokio::net::TcpListener;

const DEFAULT_PORT: u16 = 8080;
const BODY_HEALTH: &str = r#"{"status":"ok"}"#;
const BODY_JSON: &str = r#"{"status":"ok","msg":"hello"}"#;
const BODY_404: &str = "Not Found";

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

async fn health() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        BODY_HEALTH,
    )
        .into_response()
}

async fn json() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        BODY_JSON,
    )
        .into_response()
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain")],
        BODY_404,
    )
        .into_response()
}

#[tokio::main]
async fn main() {
    let port = parse_port();
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind failed: {}", e);
            process::exit(1);
        }
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/json", get(json))
        .fallback(not_found);

    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {}", e);
        process::exit(1);
    }
}
