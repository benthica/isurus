mod server
import lifecycle
import db
import observability
import router

// Live HTTP/1.1 TCP daemon with explicit untrusted[str] -> trust() trust boundary.

pub fn parse_http_request(raw_net: untrusted[str]) -> HttpRequest {
    let raw: str = trust(raw_net)
    let mut method: str = "GET"
    let mut path: str = "/"
    let mut body: str = ""
    let mut auth_header: str = ""
    let mut client_ip: str = "127.0.0.1"
    let mut head_part: str = raw

    let sections: vec[str] = str_split(raw, "\r\n\r\n")
    let mut si: i64 = 0
    for sec in sections {
        if si == 0 {
            head_part = sec
        } else if si == 1 {
            body = sec
        }
        si = si + 1
    }

    let mut req_line: str = head_part
    let lines: vec[str] = str_split(head_part, "\r\n")
    let mut li: i64 = 0
    for ln in lines {
        if li == 0 {
            req_line = ln
        } else if str_starts_with(ln, "Authorization:") || str_starts_with(ln, "authorization:") {
            auth_header = str_trim(str_slice(ln, 14, str_len(ln)))
        } else if str_starts_with(ln, "X-Forwarded-For:") || str_starts_with(ln, "x-forwarded-for:") {
            let raw_xff: str = str_trim(str_slice(ln, 16, str_len(ln)))
            let ips: vec[str] = str_split(raw_xff, ",")
            let mut ii: i64 = 0
            for ip_tok in ips {
                if ii == 0 {
                    client_ip = str_trim(ip_tok)
                }
                ii = ii + 1
            }
        }
        li = li + 1
    }

    let tokens: vec[str] = str_split(req_line, " ")
    let mut ti: i64 = 0
    for tok in tokens {
        if ti == 0 {
            method = tok
        } else if ti == 1 {
            path = tok
        }
        ti = ti + 1
    }

    return HttpRequest {
        method: method,
        path: path,
        body: body,
        auth_header: auth_header,
        client_ip: client_ip,
    }
}

pub fn serve_http_loop(bind_addr: str, port: i64, max_requests: i64, rate_limit_per_ip: i64) -> i64
    uses [IO, Clock, Net.Listen]
{
    let listener: i64 = tcp_listen_addr(bind_addr, port)
    if listener < 0 {
        print(str_concat("{\"level\":\"error\",\"msg\":\"tcp_listen_addr failed\",\"port\":", str_concat(i64_to_str(port), "}")))
        return 1
    }
    print(str_concat("{\"level\":\"info\",\"msg\":\"listening\",\"addr\":\"", str_concat(bind_addr, str_concat("\",\"port\":", str_concat(i64_to_str(port), "}")))))

    let start_s: i64 = clock_now_s()
    let mut st: BackendState = new_backend_state_with_limits("isurus-api", 128, 16, rate_limit_per_ip, start_s)
    let mut served: i64 = 0
    let mut running: bool = true

    while running {
        if max_requests > 0 && served >= max_requests {
            st = BackendState {
                service_name: st.service_name,
                lc: initiate_drain(st.lc),
                pool: st.pool,
                auth: st.auth,
                limiter: st.limiter,
                veil: st.veil,
                req_seq: st.req_seq,
                total_5xx: st.total_5xx,
                auth_denied: st.auth_denied,
            }
            running = false
        } else {
            let client: i64 = tcp_accept_timeout(listener, 250)
            if client >= 0 {
                let now_s: i64 = clock_now_s()
                match tcp_read_timeout(client, 16384, 2000) {
                    Ok(raw_net) => {
                        let req: HttpRequest = parse_http_request(raw_net)
                        let resp: HttpResponse = handle_request(st, req, now_s)
                        let wire: str = format_http_response(resp)
                        let _w: res[i64, str] = tcp_write_all_timeout(client, wire, 2000)
                        print(resp.access_log)
                        st = resp.state
                        served = served + 1
                    },
                    Err(_) => {
                        // Timeout or client closed before sending request
                    },
                }
                tcp_close(client)
            }
        }
    }

    tcp_close(listener)
    return 0
}
