mod test_isurus_orm
import lib

pub fn test_limit_and_offset() -> bool {
    if !is_valid_limit(50) { return false }
    if is_valid_limit(-1) { return false }
    if clamp_offset(-10) != 0 { return false }
    return clamp_limit(0) > 0
}
