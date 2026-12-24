mod jsonrpc

pub enum RpcId {
    Absent,
    Null,
    Number(i64),
    Text(str),
}

pub struct RpcRequest {
    id: RpcId,
    method: str,
    params: str,
}

pub struct RpcFailure {
    id: RpcId,
    code: i64,
    message: str,
}

pub struct RpcReply {
    id: RpcId,
    ok: bool,
    result: str,
    error_code: i64,
    error_message: str,
}

pub fn rpc_parse_error() -> i64 {
    return -32700
}

pub fn rpc_invalid_request() -> i64 {
    return -32600
}

pub fn rpc_method_not_found() -> i64 {
    return -32601
}

pub fn rpc_invalid_params() -> i64 {
    return -32602
}

pub fn rpc_internal_error() -> i64 {
    return -32603
}

fn rpc_is_object(raw: str) -> bool {
    return json_is_valid(raw) && str_starts_with(str_trim(raw), "{")
}

fn rpc_is_container(raw: str) -> bool {
    return str_starts_with(raw, "{") || str_starts_with(raw, "[")
}

// Fractional, oversized, boolean and container ids are rejected.
fn rpc_read_id(raw: str) -> res[RpcId, str] {
    if !json_has_key(raw, "id") {
        return Ok(RpcId.Absent)
    }
    match json_get_str(raw, "id") {
        Some(text) => return Ok(RpcId.Text(text)),
        None => {}
    }
    match json_get_i64(raw, "id") {
        Some(n) => return Ok(RpcId.Number(n)),
        None => {}
    }
    match json_get(raw, "id") {
        Some(value) => {
            if str_eq(value, "null") {
                return Ok(RpcId.Null)
            }
        }
        None => {}
    }
    return Err("id must be a string, an integer or null")
}

pub fn rpc_parse_request(raw: str) -> res[RpcRequest, RpcFailure] {
    if !json_is_valid(raw) {
        return Err(RpcFailure { id: RpcId.Null, code: rpc_parse_error(), message: "invalid JSON" })
    }
    if !rpc_is_object(raw) {
        return Err(RpcFailure {
            id: RpcId.Null,
            code: rpc_invalid_request(),
            message: "request must be an object",
        })
    }
    let mut id = RpcId.Null
    match rpc_read_id(raw) {
        Ok(found) => id = found,
        Err(message) => return Err(RpcFailure {
            id: RpcId.Null,
            code: rpc_invalid_request(),
            message: message,
        }),
    }
    // An invalid message still gets an answer, so it can't stay a notification.
    let mut error_id = id
    match id {
        RpcId.Absent => error_id = RpcId.Null,
        _ => {}
    }
    let version = match json_get_str(raw, "jsonrpc") {
        Some(v) => v,
        None => "",
    }
    if !str_eq(version, "2.0") {
        return Err(RpcFailure {
            id: error_id,
            code: rpc_invalid_request(),
            message: "jsonrpc must be \"2.0\"",
        })
    }
    let method = match json_get_str(raw, "method") {
        Some(m) => m,
        None => "",
    }
    if str_len(method) == 0 {
        return Err(RpcFailure {
            id: error_id,
            code: rpc_invalid_request(),
            message: "method must be a non-empty string",
        })
    }
    let mut params = ""
    if json_has_key(raw, "params") {
        let is_text = match json_get_str(raw, "params") {
            Some(_) => true,
            None => false,
        }
        match json_get(raw, "params") {
            Some(value) => params = value,
            None => {}
        }
        if is_text || !rpc_is_container(params) {
            return Err(RpcFailure {
                id: error_id,
                code: rpc_invalid_request(),
                message: "params must be an object or an array",
            })
        }
    }
    return Ok(RpcRequest { id: id, method: method, params: params })
}

pub fn rpc_is_notification(request: RpcRequest) -> bool {
    match request.id {
        RpcId.Absent => return true,
        _ => return false,
    }
}

// Returns the raw items of a batch, or None if `raw` is not a JSON array.
// JSON-RPC treats an empty batch as an invalid request.
pub fn rpc_batch_items(raw: str) -> opt[vec[str]] {
    let count = match json_array_len(raw) {
        Some(n) => n,
        None => -1,
    }
    if count < 0 {
        return None
    }
    let mut items: vec[str] = []
    let mut i = 0
    while i < count {
        match json_array_at(raw, i) {
            Some(item) => items.push(item),
            None => return None,
        }
        i = i + 1
    }
    return Some(items)
}

pub fn rpc_id_json(id: RpcId) -> str {
    match id {
        RpcId.Number(n) => return i64_to_str(n),
        RpcId.Text(text) => return json_quote(text),
        _ => return "null",
    }
}

fn rpc_message(id: RpcId, tail: str) -> str {
    let head = str_concat("{\"jsonrpc\":\"2.0\",\"id\":", rpc_id_json(id))
    return str_concat(str_concat(str_concat(head, ","), tail), "}")
}

// `result` must be JSON. Anything else becomes an internal error, so a bad
// handler can't inject fields into the reply.
pub fn rpc_result(id: RpcId, result: str) -> str {
    if !json_is_valid(result) {
        return rpc_error(id, rpc_internal_error(), "handler returned invalid JSON")
    }
    return rpc_message(id, json_raw_field_raw("result", result))
}

pub fn rpc_error(id: RpcId, code: i64, message: str) -> str {
    let body = json_raw_object_2(
        json_raw_field_i64("code", code),
        json_raw_field_str("message", message),
    )
    return rpc_message(id, json_raw_field_raw("error", body))
}

pub fn rpc_failure_json(failure: RpcFailure) -> str {
    return rpc_error(failure.id, failure.code, failure.message)
}

fn rpc_call_body(method: str, params: str) -> res[str, str] {
    if str_len(method) == 0 {
        return Err("method must not be empty")
    }
    let head = json_raw_field_str("method", method)
    if str_len(params) == 0 {
        return Ok(head)
    }
    if !json_is_valid(params) || !rpc_is_container(str_trim(params)) {
        return Err("params must be a JSON object or array")
    }
    return Ok(str_concat(str_concat(head, ","), json_raw_field_raw("params", params)))
}

// Pass "" as `params` to leave them out.
pub fn rpc_request(id: RpcId, method: str, params: str) -> res[str, str] {
    match id {
        RpcId.Absent => return rpc_notification(method, params),
        _ => {}
    }
    let body = rpc_call_body(method, params)?
    return Ok(rpc_message(id, body))
}

pub fn rpc_notification(method: str, params: str) -> res[str, str] {
    let body = rpc_call_body(method, params)?
    return Ok(str_concat(str_concat("{\"jsonrpc\":\"2.0\",", body), "}"))
}

pub fn rpc_parse_reply(raw: str) -> res[RpcReply, str] {
    if !rpc_is_object(raw) {
        return Err("reply must be a JSON object")
    }
    let version = match json_get_str(raw, "jsonrpc") {
        Some(v) => v,
        None => "",
    }
    if !str_eq(version, "2.0") {
        return Err("jsonrpc must be \"2.0\"")
    }
    let id = rpc_read_id(raw)?
    match id {
        RpcId.Absent => return Err("reply has no id"),
        _ => {}
    }
    let has_result = json_has_key(raw, "result")
    if has_result == json_has_key(raw, "error") {
        return Err("reply needs either result or error")
    }
    if has_result {
        let mut result = ""
        match json_get_str(raw, "result") {
            Some(text) => result = json_quote(text),
            None => {
                match json_get(raw, "result") {
                    Some(value) => result = value,
                    None => return Err("result is unreadable"),
                }
            }
        }
        return Ok(RpcReply { id: id, ok: true, result: result, error_code: 0, error_message: "" })
    }
    let error = match json_get(raw, "error") {
        Some(value) => value,
        None => "",
    }
    let mut code = 0
    match json_get_i64(error, "code") {
        Some(n) => code = n,
        None => return Err("error code must be an integer"),
    }
    match json_get_str(error, "message") {
        Some(message) => return Ok(RpcReply {
            id: id,
            ok: false,
            result: "",
            error_code: code,
            error_message: message,
        }),
        None => return Err("error message must be a string"),
    }
    return Err("unreachable")
}
