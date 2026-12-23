mod test_json_codec

import lib

pub fn test_string_escaping_and_key_escaping() -> bool {
    let raw_val = "hello \"world\"\\line1\nline2\t\r\n"
    let f = json_field_str("msg\n\"k\"", raw_val)
    let obj = json_object_1(f)
    if !json_validate(obj) {
        return false
    }
    if !str_eq(json_str("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"") {
        return false
    }
    let expected = "{\"msg\\n\\\"k\\\"\":\"hello \\\"world\\\"\\\\line1\\nline2\\t\\r\\n\"}"
    return str_eq(obj, expected)
}

pub fn test_numbers_booleans_and_null() -> bool {
    let obj = json_object_3(
        json_field_i64("count", -42),
        json_field_bool("active", true),
        json_field_null("deleted_at"),
    )
    if !json_validate(obj) {
        return false
    }
    if !str_eq(obj, "{\"count\":-42,\"active\":true,\"deleted_at\":null}") {
        return false
    }
    let count_ok = match json_get_i64_field(obj, "count") {
        Some(n) => n == -42,
        None => false,
    }
    let active_ok = match json_get_bool_field(obj, "active") {
        Some(b) => b,
        None => false,
    }
    let deleted_exists = json_key_exists(obj, "deleted_at")
    let deleted_raw_ok = match json_get_raw_field(obj, "deleted_at") {
        Some(v) => str_eq(v, "null"),
        None => false,
    }
    let inactive = json_object_1(json_field_bool("active", false))
    let inactive_ok = match json_get_bool_field(inactive, "active") {
        Some(b) => !b,
        None => false,
    }
    return count_ok && active_ok && deleted_exists && deleted_raw_ok && inactive_ok
}

pub fn test_nested_objects_and_arrays() -> bool {
    let tags = json_array_3(json_str("api"), json_str("v1"), json_str("a\"b"))
    let flags = json_array_2(json_bool(true), json_bool(false))
    let single = json_array_1(json_i64(7))
    let nested = json_object_3(
        json_field_raw("tags", tags),
        json_field_raw("flags", flags),
        json_field_raw("single", single),
    )
    let root = json_object_2(
        json_field_str("name", "isurus"),
        json_field_raw("meta", nested),
    )
    if !json_validate(root) {
        return false
    }
    let name_ok = match json_get_str_field(root, "name") {
        Some(s) => str_eq(s, "isurus"),
        None => false,
    }
    let meta_raw = match json_get_raw_field(root, "meta") {
        Some(m) => m,
        None => "",
    }
    if !json_validate(meta_raw) {
        return false
    }
    let empty_ok = str_eq(json_object_empty(), "{}") && str_eq(json_array_empty(), "[]")
    let fields = [json_field_i64("a", 1), json_field_str("b", "two")]
    let vec_obj = json_object_fields(fields)
    let vec_ok = json_validate(vec_obj) && str_eq(vec_obj, "{\"a\":1,\"b\":\"two\"}")
    let kv_obj = json_object_from_kv(["k1", "k2"], [json_i64(10), json_bool(false)])
    let kv_ok = json_validate(kv_obj)
    let arr_items = json_array_items([json_str("x"), json_i64(2), json_null()])
    let arr_ok = json_validate(arr_items) && str_eq(arr_items, "[\"x\",2,null]")
    return name_ok && empty_ok && vec_ok && kv_ok && arr_ok
}

pub fn test_missing_wrong_type_and_invalid_json() -> bool {
    let valid = json_object_2(
        json_field_str("name", "alice"),
        json_field_i64("age", 30),
    )
    if json_key_exists(valid, "missing") {
        return false
    }
    let missing_str = match json_get_str_field(valid, "missing") {
        Some(_) => false,
        None => true,
    }
    let wrong_i64 = match json_get_i64_field(valid, "name") {
        Some(_) => false,
        None => true,
    }
    let wrong_bool = match json_get_bool_field(valid, "age") {
        Some(_) => false,
        None => true,
    }
    let wrong_str = match json_get_str_field(valid, "age") {
        Some(_) => false,
        None => true,
    }
    let bad = "{\"name\":\"alice\",\"age\":}"
    if json_validate(bad) {
        return false
    }
    if json_key_exists(bad, "name") {
        return false
    }
    let bad_str = match json_get_str_field(bad, "name") {
        Some(_) => false,
        None => true,
    }
    let bad_i64 = match json_get_i64_field(bad, "age") {
        Some(_) => false,
        None => true,
    }
    let bad_bool = match json_get_bool_field(bad, "ok") {
        Some(_) => false,
        None => true,
    }
    let bad_raw = match json_get_raw_field(bad, "name") {
        Some(_) => false,
        None => true,
    }
    return missing_str && wrong_i64 && wrong_bool && wrong_str && bad_str && bad_i64 && bad_bool && bad_raw
}
