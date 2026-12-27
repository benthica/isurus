# Isurus OS-Level Capability Sandbox (`runtime/isurus_os_sandbox.h`)

Isurus's type/effect checker enforces `uses [FS, Net, Proc, FFI]` statically on all Isurus code. When calling external C libraries via `extern "C"` (`FFI`) or spawning subprocesses (`Proc`), `runtime/isurus_os_sandbox.h` provides opt-in **kernel-enforced OS sandboxing** with zero external dependencies and strict ISO C99 compliance.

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
```
