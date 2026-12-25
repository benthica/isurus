# `yaml`: YAML to JSON

Converts a safe subset of YAML 1.2 to JSON. Read the result with the `json_*` builtins. Anything outside the subset is an error with a line number.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

## Example

```isurus
match yaml_to_json("name: agent\ntools: [read, diff]\n") {
    Ok(json) => print(json),
    Err(e) => print(yaml_error_text(e)),
}
```

This prints `{"name":"agent","tools":["read","diff"]}`.

## API

| Function | Behavior |
| --- | --- |
| `yaml_to_json(source) -> res[str, YamlError]` | Converts one document to compact JSON. |
| `yaml_error_text(error) -> str` | Formats an error as `line N: message`. |

## What it reads

- Maps and lists in block style, and in `[]` and `{}` on one line
- Plain, `'single'` and `"double"` quoted values on one line
- `|` and `>` strings, with `-` and `+`
- Comments, and one document with optional `---` and `...`

Values follow the YAML 1.2 core schema, so `no`, `on` and `2024-01-02` are strings.

## What it rejects

- Anchors, aliases, tags and merge keys
- Duplicate keys, and keys that are not plain or quoted text
- Values that continue on another line, except `|` and `>`
- Tabs in indentation, directives and more than one document
- `.inf` and `.nan`, which JSON can't hold

A document can have up to 1 MiB, 16 KiB per line, 64 levels and 10,000 keys per map.
