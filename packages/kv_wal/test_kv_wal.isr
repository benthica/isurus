mod test_kv_wal
import lib

pub fn test_kv_helpers() -> bool {
    if str_len(kv_zero_hash()) <= 0 { return false }
    if kv_parse_i64("42") != 42 { return false }
    return kv_find_char("a:b", ":", 0) == 1
}
