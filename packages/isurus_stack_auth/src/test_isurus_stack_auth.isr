mod test_isurus_stack_auth
import lib

pub fn test_auth_helpers() -> bool {
    if role_rank("admin") <= role_rank("viewer") { return false }
    if !is_token_time_valid(1000, 900, 2000, 30) { return false }
    if is_token_time_valid(2500, 900, 2000, 30) { return false }
    if has_crlf("ok") { return false }
    return has_crlf("bad\r\n")
}
