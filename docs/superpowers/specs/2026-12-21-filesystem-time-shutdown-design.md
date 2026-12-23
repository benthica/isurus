# Filesystem, Time Zone & Shutdown — Design Spec

Date: 2026-12-21
Status: Proposed
Stream: 2 of 4 (Filesystem & lifecycle)
Related: `2026-12-21-async-tcp-design.md`, `2026-12-21-http-websocket-design.md`

## Goal

Fill the remaining practical gaps of `ROADMAP.md` item 22 around the host:
directory traversal under `FS.Read`, timezone-aware formatting, and a shutdown
contract that works with blocked I/O on all three OSes.

## Current state (verified)

- FS builtins: `fs_read(path) -> res[str, str]` (`FS.Read`),
  `fs_write(path, data) -> res[i64, str]` (`FS.Write`),
  `fs_exists(path) -> bool` (`FS.Read`), `fs_remove(path) -> res[i64, str]`
  (`FS.Write`) — `src/checker.rs:601–632`. `allow_paths` checks are lexical
  (`runtime/isurus_rt.h:1366`).
- Time: `time_format_utc(ms, fmt) -> str` and `time_parse_utc(s)` exist
  (proleptic Gregorian, no OS TZ APIs), supporting `%% %Y %y %m %d %H %M %S %s`
  (`runtime/isurus_rt.h:4525`). `time_parse_utc` already accepts explicit
  `±HH:MM` offsets (`:4585`). `time_format_iso8601` / `time_parse_iso8601` exist.
  `clock_now_s` / `clock_now_ns` are `Clock`-gated.
- Signals: `signal_trap_int() -> unit` (no capability) registers a flag;
  `signal_interrupted() -> bool` reads it. POSIX traps `SIGINT` and `SIGTERM`
  with `SA_RESTART` cleared; Windows uses `SetConsoleCtrlHandler` for
  `CTRL_C_EVENT`, `CTRL_BREAK_EVENT`, `CTRL_CLOSE_EVENT`
  (`runtime/isurus_rt.h:2732–2767`). The flag is shared and does not say which
  signal fired.
- Timeout I/O checks the flag only *before* waiting
  (`tcp_read_timeout :2967`, `tcp_write_all_timeout :3009`), so a signal
  arriving during a blocked wait is not guaranteed to wake the wait. There is
  no test that sends a real signal.

## Design A — Directory traversal

Recommend a shallow, explicit API first; recursion is a separate opt-in.

```isurus
fs_list_dir(path: str) -> res[vec[str], str]
```

- Capability: `FS.Read`. Added to the privileged-sink and scoped-capability
  tables in `src/checker.rs` alongside `fs_read`/`fs_exists`.
- `path` must be an existing directory under the `allow_paths` policy. The
  policy guard runs before `opendir`/`FindFirstFileW`.
- Returns entry **basenames only** (no separator appended), excluding `.` and
  `..`. Order is deterministic: byte-wise ascending on UTF-8 bytes, independent
  of OS enumeration order.
- Errors (`res` `Err(str)`): missing path, not a directory, permission denied,
  policy violation, invalid UTF-8 name. Message is a short stable code-free
  string like the existing `fs_*` errors.
- POSIX: `opendir`/`readdir` with `d_name` validated as UTF-8; Windows:
  `FindFirstFileW`/`FindNextFileW` with `WideCharToMultiByte(CP_UTF8)`.
  Handles closed on every path, including errors and `isurus_oom`.
- Symlinks are returned as their own names and not followed. `allow_paths`
  remains lexical in v1; document that a symlinked directory inside an allowed
  root can point outside it, and schedule resolved-boundary enforcement as a
  follow-up decision (not silently claimed as safe).
- `vec[str]` is non-`Send`; unchanged.
- **Non-goals:** recursive walk (`fs_walk` later, with depth cap and explicit
  cycle/symlink policy), globbing, stat metadata, file contents.

## Design B — Time zone conversion

Two stages, because fixed offsets and named zones are different problems.

### Stage 1 — Fixed offset (portable, hermetic)

```isurus
time_format_offset(ms: i64, offset_minutes: i64, fmt: str) -> str
```

- Capability: none (explicit instant and explicit offset; no host clock).
- `offset_minutes` is east-positive (UTC+02:00 = `120`, India = `330`,
  UTC−03:30 = `-210`). Valid range `[-1439, 1439]`. Out of range returns `""`
  (matches `time_format_iso8601`'s `""` on unrepresentable year), and callers
  that need a typed error can validate before calling.
- Formatting applies the offset to the instant before field extraction, using
  overflow-checked arithmetic. `%z` is added and renders `±HHMM` (and `%:z` may
  be added for `±HH:MM`); unknown directives still emit `%X` literally.
- `%s` remains the **UTC epoch** of the instant (not shifted).
- `%Y`/`%y`/`%m`/`%d`/`%H`/`%M`/`%S` reflect the offset local time.
- Avoid `INT64` overflow when `ms + offset*60000` would wrap by clamping /
  returning `""`.

### Stage 2 — Named zones and DST (separate API, separate decision)

Do **not** overload `time_format_utc`. Two candidate approaches:

- **Host-local (cheap, non-hermetic):** `time_format_local(now_ms, fmt)`
  gated by `Clock`, using `localtime_r` / `localtime_s`. Output depends on the
  host `TZ` environment, so `--hardened` hermeticity and reproducibility need
  an explicit warning. Good for displaying "local time" on a desktop/CLI.
- **Portable zone database (expensive, deterministic):** vendored tzdata update
  with `time_zone_convert(ms, zone_id) -> res[...]`, plus DST gap/overlap
  rules and ambiguous-time resolution.

Recommendation: ship host-local as a clearly labeled Stage 2a only if a
tenant actually needs it; otherwise a re-executable choice belongs to an
application using `Env`. Full tzdata is out of scope until the roadmap asks
for it.

## Design C — Graceful shutdown (`SIGINT` / `SIGTERM`)

Keep the existing API unchanged and add observability + wakeup guarantees.

- **C1 — Signal reason.** Add
  `signal_last() -> i64` returning `0` (none), `2` (SIGINT/CTRL_C), `15`
  (SIGTERM). POSIX handler records the first signal; Windows maps
  `CTRL_C_EVENT`/`CTRL_BREAK_EVENT` to `2` and close/shutdown events to `15`.
  Existing `signal_interrupted()` keeps its boolean meaning.
- **C2 — Bounded wakeup for blocked waits.** All blocking timeout waits
  (`tcp_accept_timeout`, `tcp_read_timeout`, `tcp_write_all_timeout`, and the
  new async loop in the async spec) poll in slices of at most 100 ms and
  re-check `signal_interrupted()` between slices. On interruption they return
  the existing failed result (or a distinguishable `"interrupted"` error where
  a `res` already carries a string). `http_serve_n` stops accepting after the
  flag is set and closes the listener; see the HTTP spec for exact response
  behavior.
- **C3 — Document Windows differences.** `SIGTERM` does not exist as a POSIX
  kill; Windows console handlers cover Ctrl+C/Ctrl+Break/window close with a
  short OS-imposed timeout on close. Windows Services (SCM `SERVICE_CONTROL_STOP`)
  and `TerminateProcess` are separate; do not claim `TerminateProcess` is
  graceful. POSIX `SA_RESTART` remains cleared.

**Contract:** after `signal_trap_int()` has run, a process performing only
bounded waits above observes `signal_interrupted() == true` within 100 ms of
signal delivery on POSIX and after the console handler runs on Windows. The
application decides what "graceful stop" means by choosing to stop accepting,
finish in-flight work up to a deadline, and exit with code 0.

## Testing

- Directory: temp dir with empty, populated, Unicode, and hidden-ish names;
  deterministic order; file path errors; missing path errors; `allow_paths`
  denial; `E204` (missing `FS.Read`) and `E221` scope failure; handle cleanup
  under ASan/LSan (Linux job).
- Time: positive, negative, and half-hour offsets; date and year rollover
  (e.g., 2026-12-31 23:30 −02:00); pre-epoch instants; `%s` stays UTC; offset
  bounds `±1439` and out-of-range `1440`; format/parse round-trip.
- Signals: on Unix, spawn the compiled child directly, wait until it signals
  readiness, send real `SIGTERM` and `SIGINT` in separate cases, assert it
  observes the flag and exits within a bound with the right reason. On Windows,
  test the handler via `GenerateConsoleCtrlEvent` where the harness allows it,
  else assert the flag-mapping unit and skip the external delivery case
  explicitly. Extend the current smoke test at `tests/integration.rs:2013`.
- No test may rely on `/tmp` or Unix-only shell commands (AGENTS.md).

## Files touched (implementation)

- `runtime/isurus_rt.h` — `fs_list_dir` backends, `time_format_offset` +
  `%z`, signal reason, sliced waits.
- `src/checker.rs` — `fs_list_dir` signature (`FS.Read`, privileged sink list),
  `time_format_offset`, `signal_last`.
- `src/codegen_c.rs` — builtin dispatch entries.
- `SPEC.md` — new builtins, capability/policy notes, offset ranges.
- `tests/integration.rs` — cases above.

## Milestones

1. M1 — `fs_list_dir` + policy/scoped tests + sanitizer cleanup.
2. M2 — `time_format_offset` + `%z` + round-trip tests.
3. M3 — `signal_last` + sliced waits + real-signal tests.
4. M4 — optional host-local `time_format_local` decision (out of scope here).

## Risks

- Changing waits to slice polling adds small wakeup overhead; 100 ms is a
  trade-off between shutdown latency and idle wakeups.
- Lexical `allow_paths` with symlinks is a known gap; documenting it is
  mandatory, and resolved-boundary enforcement is a follow-up.
- Windows console events give limited time before forced termination; the
  shutdown contract must stay honest about that.
