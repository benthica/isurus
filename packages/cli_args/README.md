# `cli_args`

Pure 0-cap POSIX/GNU CLI argument, flag, option, and subcommand parser for Isurus services and CLI tools.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `cli_args` are **pure** (`uses []`) and require zero capabilities.

## API

| Symbol | Description |
| --- | --- |
| `CliOption` | Key/value pair (`name: str`, `value: str`) captured from `--key=val`, `--key val`, or `-k val`. |
| `CliParseResult` | Structured parse output (`ok`, `error`, `subcommand`, `flags`, `options`, `positionals`). |
| `parse_args(argv, value_flags)` | Parses flags, options, negative numbers, `--` separator, and positional arguments. |
| `parse_args_with_subcommand(argv, value_flags)` | Parses arguments and captures the first positional token before `--` as `subcommand`. |
| `has_flag(r, name)` | Returns `true` if boolean flag `name` is set (respecting `--no-<flag>` overrides). |
| `get_option(r, name)` | Returns `opt[str]` for the last value provided for `name`. |
| `get_option_all(r, name)` | Returns all values provided for a repeatable option in order. |
| `get_option_or(r, name, default_val)` | Returns the option value or `default_val` if absent. |
| `parse_i64_strict(raw)` | Overflow-safe strict signed integer parser. |
| `get_option_i64(r, name)` | Retrieves and strictly parses option `name` as `res[i64, str]`. |
| `get_option_bool(r, name, default_val)` | Parses boolean option (`true`/`1`/`yes` vs `false`/`0`/`no`). |
| `validate_required_options(r, required)` | Verifies that all required option names are present; fails closed on parse errors. |
| `positional_count(r)` / `get_positional(r, idx)` | Safe bounds-checked positional argument accessors. |

## Verification

```sh
isurus check --manifest packages/cli_args/isurus.toml
isurus audit --manifest packages/cli_args/isurus.toml
isurus test packages/cli_args/test_cli_args.isr
```
