# Isurus OS-Level Capability Sandbox (`runtime/isurus_os_sandbox.h`)

Isurus's type/effect checker enforces `uses [FS, Net, Proc, FFI]` statically on all Isurus code. When calling external C libraries via `extern "C"` (`FFI`) or spawning subprocesses (`Proc`), `runtime/isurus_os_sandbox.h` provides opt-in **kernel-enforced OS sandboxing** with zero external dependencies and strict ISO C99 compliance.

## Compiler CLI Integration

Pass `--os-sandbox` (advisory on non-Linux hosts) or `--os-sandbox-strict` (fail-closed: exits with code `126` if kernel enforcement cannot be installed) to `isurus build`, `isurus run`, or `isurus emit-c`:

```bash
isurus build --os-sandbox-strict app.isr -o app
isurus run --os-sandbox-strict app.isr
isurus emit-c --os-sandbox-strict app.isr
```

The C99 code generator automatically derives the kernel capability bitmask from `fn main() uses [...]`:

| `main()` capability | Kernel bitmask granted |
| --- | --- |
| `FS` | `ISURUS_SANDBOX_ALLOW_FS_READ \| ISURUS_SANDBOX_ALLOW_FS_WRITE` |
| `FS.Read` / `FS.Write` | `ISURUS_SANDBOX_ALLOW_FS_READ` / `ISURUS_SANDBOX_ALLOW_FS_WRITE` |
| `Net` (or `Net.*`) | `ISURUS_SANDBOX_ALLOW_NET` |
| `Proc` (or `Proc.*`) | `ISURUS_SANDBOX_ALLOW_PROC` |
| `FFI` (alone) | `ISURUS_SANDBOX_ALLOW_NONE` (C libraries cannot open sockets or `execve` without explicit `Net`/`Proc`) |

## Supported Enforcement Backends

| Platform | Mechanism | What It Enforces |
| --- | --- | --- |
| **Linux (x86_64 / AArch64)** | `prctl(PR_SET_NO_NEW_PRIVS)` + **`seccomp-bpf`** | Blocks `socket`/`connect`/`bind`/`listen` (`EPERM`) unless `ISURUS_SANDBOX_ALLOW_NET` is set; blocks `execve`/`execveat` (`EPERM`) unless `ISURUS_SANDBOX_ALLOW_PROC` is set; kills process on foreign ABI/arch syscall spoofing. |
| **Linux 5.13+** | **Landlock LSM** (`isurus_sandbox_apply_landlock`) | Restricts filesystem access to explicit read-only (`ro_paths`) and read-write (`rw_paths`) directory allowlists. |
| **macOS / Windows / Other** | Fail-closed / advisory guard | Returns `ISURUS_SANDBOX_ERR_UNSUPPORTED` when `strict = 1`, or `ISURUS_SANDBOX_OK` when `strict = 0`. |

## Verification

```bash
cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -Iruntime tests/os_sandbox_test.c -o /tmp/os_sandbox_test
/tmp/os_sandbox_test
cargo test --test derive_default_hash_ord_and_os_sandbox
```
