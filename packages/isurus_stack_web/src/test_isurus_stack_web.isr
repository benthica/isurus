mod test_isurus_stack_web
import lib

pub fn test_web_helpers() -> bool {
    if !is_valid_status(200) { return false }
    if is_valid_status(999) { return false }
    if !is_error_status(500) { return false }
    if clamp_non_negative(-5) != 0 { return false }
    return ceil_ms_to_sec(1500) == 2
}
