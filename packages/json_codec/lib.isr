mod json_codec

pub fn json_str(value: str) -> str {
    return json_quote(value)
}

pub fn json_i64(value: i64) -> str {
    return i64_to_str(value)
}

pub fn json_bool(value: bool) -> str {
    return json_encode_bool(value)
}

pub fn json_null() -> str {
    return "null"
}

pub fn json_field_raw(key: str, raw_value: str) -> str {
    return json_raw_field_raw(key, raw_value)
}

pub fn json_field_str(key: str, value: str) -> str {
    return json_raw_field_str(key, value)
}

pub fn json_field_i64(key: str, value: i64) -> str {
    return json_raw_field_i64(key, value)
}

pub fn json_field_bool(key: str, value: bool) -> str {
    return json_raw_field_bool(key, value)
}

pub fn json_field_null(key: str) -> str {
    return json_field_raw(key, json_null())
}

pub fn json_object_empty() -> str {
    return "{}"
}

pub fn json_object_1(f1: str) -> str {
    return json_raw_object_1(f1)
}

pub fn json_object_2(f1: str, f2: str) -> str {
    return json_raw_object_2(f1, f2)
}

pub fn json_object_3(f1: str, f2: str, f3: str) -> str {
    return json_raw_object_3(f1, f2, f3)
}

pub fn json_object_fields(fields: vec[str]) -> str {
    let mut out = "{"
    let mut i = 0
    while i < fields.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, fields[i])
        i = i + 1
    }
    return str_concat(out, "}")
}

pub fn json_object_from_kv(keys: vec[str], vals: vec[str]) -> str {
    return json_object_build(keys, vals)
}

pub fn json_array_empty() -> str {
    return "[]"
}

pub fn json_array_1(v1: str) -> str {
    return str_concat(str_concat("[", v1), "]")
}

pub fn json_array_2(v1: str, v2: str) -> str {
    let inner = str_concat(str_concat(v1, ","), v2)
    return str_concat(str_concat("[", inner), "]")
}

pub fn json_array_3(v1: str, v2: str, v3: str) -> str {
    let p1 = str_concat(str_concat(v1, ","), v2)
    let inner = str_concat(str_concat(p1, ","), v3)
    return str_concat(str_concat("[", inner), "]")
}

pub fn json_array_items(items: vec[str]) -> str {
    return json_array_build(items)
}

pub fn json_validate(raw: str) -> bool {
    return json_is_valid(raw)
}

pub fn json_key_exists(raw: str, key: str) -> bool {
    if !json_is_valid(raw) {
        return false
    }
    return json_has_key(raw, key)
}

pub fn json_get_raw_field(raw: str, key: str) -> opt[str] {
    if !json_is_valid(raw) {
        return None
    }
    return json_get(raw, key)
}

pub fn json_get_str_field(raw: str, key: str) -> opt[str] {
    if !json_is_valid(raw) {
        return None
    }
    return json_get_str(raw, key)
}

pub fn json_get_i64_field(raw: str, key: str) -> opt[i64] {
    if !json_is_valid(raw) {
        return None
    }
    return json_get_i64(raw, key)
}

pub fn json_get_bool_field(raw: str, key: str) -> opt[bool] {
    if !json_is_valid(raw) {
        return None
    }
    return json_get_bool(raw, key)
}
