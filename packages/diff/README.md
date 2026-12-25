# `diff`: unified diffs

Compares two texts line by line, and applies a unified diff to a text. `git apply` reads the output.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

## Example

```isurus
let patch = diff_unified("a\nb\n", "a\nc\n", "a/x.txt", "b/x.txt", 3)
match diff_apply("a\nb\n", patch) {
    Ok(text) => print(text),
    Err(reason) => print(reason),
}
```

## API

| Function | Behavior |
| --- | --- |
| `diff_unified(old, new, old_name, new_name, context) -> str` | Returns a patch, or `""` when the texts are equal. |
| `diff_apply(text, patch) -> res[str, str]` | Applies a patch for one file. |
| `diff_stats(old, new) -> DiffStats` | Counts added and removed lines. |

`diff_apply` is strict: every hunk must match at the line it names. It refuses a stale patch instead of searching for a nearby match.

## Limits

- A missing final newline is kept. Lines that end in `\r\n` differ from lines that end in `\n`.
- When the changed region is larger than 4 million line pairs, the patch replaces the whole region.
