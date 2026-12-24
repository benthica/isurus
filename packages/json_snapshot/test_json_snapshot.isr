mod test_json_snapshot

import lib

pub fn test_json_escape_and_validity() -> bool {
    let raw = "a\"b\\c\nd\te\r\n"
    let esc = json_escape(raw)
    if !str_eq(esc, "a\\\"b\\\\c\\nd\\te\\r\\n") {
        return false
    }
    let wrapped = str_concat(str_concat("\"", esc), "\"")
    return json_is_valid(wrapped)
}

pub fn test_json_valid_inputs() -> bool {
    if !json_is_valid("{}") { return false }
    if !json_is_valid("[]") { return false }
    if !json_is_valid("null") { return false }
    if !json_is_valid("true") { return false }
    if !json_is_valid("false") { return false }
    if !json_is_valid("-42.5e+2") { return false }
    if !json_is_valid("{\"k\":\"v\",\"arr\":[1,2,{\"u\":\"\\u0041\"}]}") { return false }
    return true
}

pub fn test_json_invalid_inputs() -> bool {
    if json_is_valid("") { return false }
    if json_is_valid("{") { return false }
    if json_is_valid("{\"a\":1,}") { return false }
    if json_is_valid("{a:1}") { return false }
    if json_is_valid("\"bad\\q\"") { return false }
    if json_is_valid("\"bad\\u123\"") { return false }
    if json_is_valid("\"raw\nnewline\"") { return false }
    if json_is_valid("true false") { return false }
    if json_is_valid("01") { return false }
    return true
}

pub fn test_snapshot_roundtrip_and_invalid_load() -> bool
    uses [FS.Read, FS.Write]
{
    // Relative path: works on every OS (a hardcoded /tmp does not exist on Windows).
    let path = "isurus_json_snapshot_test.json"
    let payload = "{\"name\":\"isurus\",\"esc\":\"a\\\"b\\\\c\\nd\",\"ok\":true}"
    match snapshot_save(path, payload) {
        Ok(_) => {}
        Err(_) => { return false }
    }
    match snapshot_load(path) {
        Ok(body) => {
            if !str_eq(body, payload) {
                return false
            }
        }
        Err(_) => { return false }
    }
    match snapshot_save(path, "{invalid") {
        Ok(_) => { return false }
        Err(msg) => {
            if !str_eq(msg, "snapshot_save: invalid JSON") {
                return false
            }
        }
    }
    // Verify failed save did not corrupt the existing valid snapshot on disk.
    match snapshot_load(path) {
        Ok(body2) => {
            if !str_eq(body2, payload) {
                return false
            }
        }
        Err(_) => { return false }
    }
    // Write invalid JSON directly and confirm snapshot_load rejects it.
    match fs_write(path, "{\"unterminated\":") {
        Ok(_) => {}
        Err(_) => { return false }
    }
    match snapshot_load(path) {
        Ok(_) => { return false }
        Err(msg) => {
            if !str_eq(msg, "snapshot_load: invalid JSON") {
                return false
            }
        }
    }
    match fs_remove(path) {
        Ok(_) => {}
        Err(_) => { return false }
    }
    return true
}

pub fn test_nesting_depth_limit() -> bool {
    // ISURUS_MAX_JSON_DEPTH is 64; 64 nested arrays pass and 65 fail.
    let mut open64 = ""
    let mut close64 = ""
    let mut i = 0
    while i < 64 {
        open64 = str_concat(open64, "[")
        close64 = str_concat(close64, "]")
        i = i + 1
    }
    let d64 = str_concat(str_concat(open64, "1"), close64)
    if !json_is_valid(d64) {
        return false
    }
    let d65 = str_concat(str_concat("[", d64), "]")
    if json_is_valid(d65) {
        return false
    }
    return true
}
