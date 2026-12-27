mod test_isurus_stack_kv
import lib

pub fn test_resp3_encoding() -> bool {
    if !str_contains(resp3_cmd_ping(), "PING") { return false }
    return str_eq(resp3_encode_bulk("hi"), "$2\r\nhi\r\n")
}
