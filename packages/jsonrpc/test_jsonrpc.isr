mod test_jsonrpc

import lib

fn failure_of(raw: str) -> str {
    match rpc_parse_request(raw) {
        Ok(_) => return "accepted",
        Err(failure) => return rpc_failure_json(failure),
    }
}

fn echo(raw: str) -> str {
    match rpc_parse_request(raw) {
        Ok(request) => return rpc_result(request.id, "true"),
        Err(failure) => return rpc_failure_json(failure),
    }
}

pub fn test_request_fields() {
    match rpc_parse_request("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"x\"}}") {
        Ok(request) => {
            assert_str_eq(request.method, "tools/call")
            assert_str_eq(request.params, "{\"name\":\"x\"}")
            assert_str_eq(rpc_id_json(request.id), "7")
            assert(!rpc_is_notification(request))
        }
        Err(_) => assert(false),
    }
}

pub fn test_reply_keeps_id_type() {
    assert_str_eq(
        echo("{\"jsonrpc\":\"2.0\",\"id\":\"7\",\"method\":\"m\"}"),
        "{\"jsonrpc\":\"2.0\",\"id\":\"7\",\"result\":true}",
    )
    assert_str_eq(
        echo("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"m\"}"),
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":true}",
    )
    assert_str_eq(
        echo("{\"jsonrpc\":\"2.0\",\"id\":\"a\\\"b\\n\",\"method\":\"m\"}"),
        "{\"jsonrpc\":\"2.0\",\"id\":\"a\\\"b\\n\",\"result\":true}",
    )
}

pub fn test_notification_has_no_id() {
    match rpc_parse_request("{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}") {
        Ok(request) => {
            assert(rpc_is_notification(request))
            assert_str_eq(request.params, "")
        }
        Err(_) => assert(false),
    }
    match rpc_parse_request("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}") {
        Ok(request) => assert(!rpc_is_notification(request)),
        Err(_) => assert(false),
    }
}

pub fn test_invalid_requests() {
    assert(str_contains(failure_of("{\"id\":1"), "-32700"))
    assert(str_contains(failure_of("[]"), "-32600"))
    assert(str_contains(failure_of("3"), "-32600"))
    assert(str_contains(failure_of("{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"m\"}"), "\"id\":1,"))
    assert(str_contains(failure_of("{\"jsonrpc\":\"2.0\",\"id\":1}"), "method must be"))
    assert(str_contains(failure_of("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":3}"), "method must be"))
    assert(str_contains(failure_of("{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"m\"}"), "id must be"))
    assert(str_contains(failure_of("{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"m\"}"), "id must be"))
    assert(str_contains(failure_of("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":\"{}\"}"), "params must be"))
    assert(str_contains(failure_of("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":null}"), "params must be"))
}

pub fn test_nested_method_is_ignored() {
    assert(str_contains(failure_of("{\"jsonrpc\":\"2.0\",\"id\":1,\"params\":{\"method\":\"m\"}}"), "method must be"))
}

pub fn test_result_rejects_injected_fields() {
    let reply = rpc_result(RpcId.Number(1), "1,\"error\":{}")
    assert(str_contains(reply, "-32603"))
    assert(json_is_valid(reply))
}

pub fn test_build_and_parse_round_trip() {
    match rpc_request(RpcId.Number(3), "sum", "[1,2]") {
        Ok(raw) => assert_str_eq(raw, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"sum\",\"params\":[1,2]}"),
        Err(_) => assert(false),
    }
    match rpc_notification("done", "") {
        Ok(raw) => assert_str_eq(raw, "{\"jsonrpc\":\"2.0\",\"method\":\"done\"}"),
        Err(_) => assert(false),
    }
    match rpc_request(RpcId.Number(3), "sum", "1") {
        Ok(_) => assert(false),
        Err(e) => assert(str_contains(e, "params")),
    }
}

pub fn test_parse_reply() {
    match rpc_parse_reply(rpc_result(RpcId.Text("a"), "\"line\\n\"")) {
        Ok(reply) => {
            assert(reply.ok)
            assert_str_eq(reply.result, "\"line\\n\"")
        }
        Err(_) => assert(false),
    }
    match rpc_parse_reply(rpc_error(RpcId.Number(2), rpc_method_not_found(), "no such method")) {
        Ok(reply) => {
            assert(!reply.ok)
            assert_eq(reply.error_code, -32601)
            assert_str_eq(reply.error_message, "no such method")
        }
        Err(_) => assert(false),
    }
    match rpc_parse_reply("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1,\"error\":{}}") {
        Ok(_) => assert(false),
        Err(e) => assert(str_contains(e, "either")),
    }
}

pub fn test_batch() {
    match rpc_batch_items("[{\"a\":1}, 2]") {
        Some(items) => {
            assert_eq(items.len(), 2)
            assert_str_eq(items[0], "{\"a\":1}")
        }
        None => assert(false),
    }
    match rpc_batch_items("{}") {
        Some(_) => assert(false),
        None => {}
    }
}
