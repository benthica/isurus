mod v08_str_json_test

pub fn test_strings() {
    let clean = str_trim("  isurus  ")
    assert_str_eq(clean, "isurus")
    assert(str_contains(clean, "sur"))
    assert_eq(str_len(clean), 6)
    let joined = str_concat("v", i64_to_str(8))
    assert_str_eq(joined, "v8")
}

pub fn test_json_extract() {
    let payload = "{\"status\": \"ok\", \"code\": 200, \"healthy\": true}"
    match json_get(payload, "status") {
        Some(v) => assert_str_eq(v, "ok"),
        None => assert(false),
    }
    match json_get(payload, "code") {
        Some(v) => assert_str_eq(v, "200"),
        None => assert(false),
    }
    match json_get(payload, "missing") {
        Some(_) => assert(false),
        None => assert(true),
    }
}

pub fn main()
    uses [IO]
{
    print(str_concat("isurus ", i64_to_str(8)))
}
