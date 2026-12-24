mod test_yaml

import lib

fn convert(source: str) -> str {
    match yaml_to_json(source) {
        Ok(json) => return json,
        Err(e) => return yaml_error_text(e),
    }
}

pub fn test_nested_maps_and_lists() {
    assert_str_eq(
        convert("# tools\nname: agent\ntools:\n  - name: read\n    paths: [docs, 'a, b']\n  - name: diff\nlimits: {steps: 8, dry: true}\n"),
        "{\"name\":\"agent\",\"tools\":[{\"name\":\"read\",\"paths\":[\"docs\",\"a, b\"]},{\"name\":\"diff\"}],\"limits\":{\"steps\":8,\"dry\":true}}",
    )
}

pub fn test_core_schema_scalars() {
    assert_str_eq(
        convert("a: no\nb: null\nc: ~\nd:\ne: 007\nf: .5\ng: 0x1F\nh: 1_000\ni: 2024-01-02\nj: 1e3\n"),
        "{\"a\":\"no\",\"b\":null,\"c\":null,\"d\":null,\"e\":7,\"f\":0.5,\"g\":31,\"h\":\"1_000\",\"i\":\"2024-01-02\",\"j\":1e3}",
    )
}

pub fn test_quotes_and_comments() {
    assert_str_eq(
        convert("a: 'it''s' # c\nb: \"x\\ty\\u00e9\\x41\"\nc: x#y\nd: http://h/p#f\n\"k: 1\": v\n"),
        "{\"a\":\"it's\",\"b\":\"x\\tyéA\",\"c\":\"x#y\",\"d\":\"http://h/p#f\",\"k: 1\":\"v\"}",
    )
}

pub fn test_block_strings() {
    assert_str_eq(
        convert("a: |\n  x\n   y\n\n  z\n\nb: >\n  one\n  two\n\n  three\nc: |-\n  end\n\n"),
        "{\"a\":\"x\\n y\\n\\nz\\n\",\"b\":\"one two\\nthree\\n\",\"c\":\"end\"}",
    )
    assert_str_eq(convert("a: |+\n  x\n\n"), "{\"a\":\"x\\n\\n\"}")
    assert_str_eq(convert("a: |\n  x"), "{\"a\":\"x\"}")
}

pub fn test_list_layouts() {
    assert_str_eq(convert("a:\n- 1\n- 2\nb: 3\n"), "{\"a\":[1,2],\"b\":3}")
    assert_str_eq(convert("- - 1\n  - 2\n-\n  - 3\n- \n"), "[[1,2],[3],null]")
}

pub fn test_document_markers() {
    assert_str_eq(convert(""), "null")
    assert_str_eq(convert("---\na: 1\n...\n"), "{\"a\":1}")
    assert_str_eq(convert("a:\r\n  - 1\r\n"), "{\"a\":[1]}")
    assert(str_contains(convert("a: 1\n---\nb: 2\n"), "line 2: only one document"))
}

pub fn test_unsupported_input_is_an_error() {
    assert_str_eq(convert("a: 1\na: 2\n"), "line 2: duplicate key: a")
    assert(str_contains(convert("a: &x 1\n"), "anchors"))
    assert(str_contains(convert("a: *x\n"), "anchors"))
    assert(str_contains(convert("a: !!str 1\n"), "tags"))
    assert(str_contains(convert("<<: 1\n"), "merge keys"))
    assert(str_contains(convert("a: b: c\n"), "quote a value"))
    assert(str_contains(convert("a: x\n  y\n"), "unexpected indentation"))
    assert(str_contains(convert("a:\n\tb: 1\n"), "tabs"))
    assert(str_contains(convert("a: [1,\n 2]\n"), "same line"))
    assert(str_contains(convert("a: {k: # c}\n"), "same line"))
    assert(str_contains(convert("a: \"x\\0\"\n"), "escape"))
    assert(str_contains(convert("a: .inf\n"), "infinity"))
}

pub fn test_output_is_always_json() {
    assert(json_is_valid(convert("\"a\\\"b\": 'c\"d'\ne: \"\\\\\"\n")))
}

pub fn test_deep_nesting_is_refused() {
    let mut flow = ""
    let mut dashes = ""
    let mut i = 0
    while i < 500 {
        flow = str_concat(flow, "[")
        dashes = str_concat(dashes, "- ")
        i = i + 1
    }
    assert(str_contains(convert(flow), "too deep"))
    assert(str_contains(convert(str_concat(dashes, "x")), "too deep"))
}
