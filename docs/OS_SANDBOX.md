# Isurus Cross-OS Capability Sandbox (`runtime/isurus_os_sandbox.h`)

Isurus's type/effect checker enforces `uses [FS, Net, Proc, FFI]` statically on all Isurus code. When calling external C libraries via `extern "C"` (`FFI`) or spawning subprocesses (`Proc`), `runtime/isurus_os_sandbox.h` provides opt-in **kernel-enforced OS sandboxing across Linux, macOS, and Windows** with zero external dependencies and strict ISO C99 compliance.

## Compiler CLI Integration

Pass `--os-sandbox` (advisory: degrades gracefully if the host OS cannot enforce a rule), `--os-sandbox-strict` (fail-closed: exits with code `126` if kernel enforcement cannot be installed), and optional repeatable filesystem allowlists `--sandbox-ro <path>` / `--sandbox-rw <path>` to `isurus build`, `isurus run`, or `isurus emit-c`:

```bash
isurus build --os-sandbox-strict --sandbox-ro /etc --sandbox-rw /var/lib/app app.isr -o app
isurus run --os-sandbox-strict --sandbox-ro ./config app.isr
isurus emit-c --os-sandbox-strict --sandbox-ro /etc app.isr
```

At startup in `main()`, codegen emits a single unified `isurus_sandbox_apply(mask, ro_paths, ro_count, rw_paths, rw_count, strict)` call with a capability bitmask derived from `fn main() uses [...]`:

| `main()` capability | Kernel bitmask granted |
| --- | --- |
| `FS` | `ISURUS_SANDBOX_ALLOW_FS_READ \| ISURUS_SANDBOX_ALLOW_FS_WRITE` |
| `FS.Read` / `FS.Write` | `ISURUS_SANDBOX_ALLOW_FS_READ` / `ISURUS_SANDBOX_ALLOW_FS_WRITE` |
| `Net` (or `Net.*`) | `ISURUS_SANDBOX_ALLOW_NET` |
| `Proc` (or `Proc.*`) | `ISURUS_SANDBOX_ALLOW_PROC` |
| `FFI` (alone) | `ISURUS_SANDBOX_ALLOW_NONE` (C libraries cannot open sockets or spawn processes without explicit `Net`/`Proc`) |

## Cross-OS Enforcement Matrix

| Platform | Kernel Mechanism | Network (`!Net`) | Process (`!Proc`) | Filesystem Allowlist (`--sandbox-ro`/`--sandbox-rw`) | Privilege Hardening |
| --- | --- | --- | --- | --- | --- |
| **Linux (x86_64 / AArch64)** | `prctl(PR_SET_NO_NEW_PRIVS)` + **`seccomp-bpf`** + **Landlock LSM (5.13+)** | Blocks `socket`/`connect`/`bind`/`listen` (`EPERM`) | Blocks `execve`/`execveat` (`EPERM`) | Enforced via Landlock LSM (`ro_paths` read-only, `rw_paths` read-write) | `PR_SET_NO_NEW_PRIVS` + kills process on foreign ABI/arch syscall spoofing |
| **macOS (ARM64 / x86_64)** | **Apple Seatbelt** (`sandbox_init_with_parameters`, SBPL v1) | Blocks `network*` (`EPERM` on `connect`/`bind`/`listen`) | Blocks `process-exec*` & `process-fork` (`EPERM`) | Enforced via parameterized `(param "RO_i")`/`(param "RW_i")` rules with `realpath` canonicalization (no SBPL string interpolation) | Single atomic Seatbelt kernel transition per process |
| **Windows (x86_64 / ARM64)** | **Win32 Job Object** + **`SetProcessMitigationPolicy`** + **Token Privilege Drop** | Blocks remote UNC/SMB DLL loads (`NoRemoteImages`); in-process socket filtering requires WFP/AppContainer | Blocks child process creation (`ActiveProcessLimit = 1` + `ProcessChildProcessPolicy`) | Advisory only; returns `ISURUS_SANDBOX_ERR_UNSUPPORTED` in `--os-sandbox-strict` mode (no in-process Win32 path allowlist without AppContainer re-exec) | `JOB_OBJECT_UILIMIT_*` desktop/clipboard isolation + `AdjustTokenPrivileges(DisableAllPrivileges)` |
| **Other OSes** | Fail-closed / advisory guard | `ERR_UNSUPPORTED` when `strict = 1`, `OK` when `strict = 0` | Same | Same | — |

## Verification

```bash
cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -Iruntime tests/os_sandbox_test.c -o /tmp/os_sandbox_test
/tmp/os_sandbox_test
cargo test --test derive_default_hash_ord_and_os_sandbox
cargo test --test macros_and_landlock_cli
```

## v3.5.0 Win32 & Cross-OS Path Guard Updates

- Windows Job Object now sets `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and enables `ProcessStrictHandleCheckPolicy` and `ProcessDynamicCodePolicy` (`ProhibitDynamicCode`).
- Adds fail-closed `isurus_sandbox_check_fs_path()` rejecting `..` traversal, UNC/device prefixes (`\\\\`, `//`), and paths outside configured `ro_paths` / `rw_paths`.
