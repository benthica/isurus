/* Isurus Cross-OS Capability Sandbox
 *   - Linux (x86_64 / AArch64): prctl(PR_SET_NO_NEW_PRIVS) + seccomp-bpf + Landlock LSM (5.13+)
 *   - macOS (ARM64 / x86_64):   Apple Seatbelt (sandbox_init_with_parameters, SBPL v1)
 *   - Windows (x86_64 / ARM64): Win32 Job Object + Process Mitigation Policy + Token Privilege Drop
 *
 * Enforces kernel-level syscall, process, network, and filesystem restrictions to back
 * Isurus's static `uses [FFI, Proc, Net, FS]` capability model at the OS boundary so
 * C libraries called via `extern "C"` cannot bypass declared permissions.
 *
 * Strict ISO C99: compiles cleanly under -std=c99 -O2 -Wall -Wextra -Werror -pthread.
 * Zero external dependencies. All functions are static inline.
 */

#ifndef ISURUS_OS_SANDBOX_H
#define ISURUS_OS_SANDBOX_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__has_include)
#if __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#define ISURUS_HAS_LANDLOCK_HEADER 1
#endif
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include <limits.h>
#include <unistd.h>
/* Declared directly to avoid Apple SDK -Wdeprecated-declarations under -Werror.
 * Both symbols reside in libSystem.B.dylib (linked automatically on macOS). */
extern int sandbox_init_with_parameters(
    const char *profile,
    uint64_t flags,
    const char *const parameters[],
    char **errorbuf);
extern void sandbox_free_error(char *errorbuf);
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Capability bitmask mirroring Isurus `uses [...]` effects */
#define ISURUS_SANDBOX_ALLOW_NONE     0U
#define ISURUS_SANDBOX_ALLOW_FS_READ  (1U << 0)
#define ISURUS_SANDBOX_ALLOW_FS_WRITE (1U << 1)
#define ISURUS_SANDBOX_ALLOW_NET      (1U << 2)
#define ISURUS_SANDBOX_ALLOW_PROC     (1U << 3)

#define ISURUS_SANDBOX_OK               0
#define ISURUS_SANDBOX_ERR_UNSUPPORTED (-1)
#define ISURUS_SANDBOX_ERR_PRCTL       (-2)
#define ISURUS_SANDBOX_ERR_SECCOMP     (-3)
#define ISURUS_SANDBOX_ERR_LANDLOCK    (-4)
#define ISURUS_SANDBOX_ERR_ARGS        (-5)
#define ISURUS_SANDBOX_ERR_SEATBELT    (-6)
#define ISURUS_SANDBOX_ERR_WIN32       (-7)

typedef struct {
    int seccomp_supported;    /* Linux seccomp-bpf supported */
    int landlock_abi_version; /* Linux Landlock ABI >= 1, 0 otherwise */
    int seatbelt_supported;   /* macOS Seatbelt (sandbox_init_with_parameters) */
    int win32_job_supported;  /* Windows Job Object + Process Mitigation Policy */
} isurus_sandbox_caps_t;

static inline isurus_sandbox_caps_t isurus_sandbox_probe(void) {
    isurus_sandbox_caps_t caps;
    caps.seccomp_supported = 0;
    caps.landlock_abi_version = 0;
    caps.seatbelt_supported = 0;
    caps.win32_job_supported = 0;
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) >= 0) {
        caps.seccomp_supported = 1;
    }
#if defined(ISURUS_HAS_LANDLOCK_HEADER) && defined(__NR_landlock_create_ruleset)
    {
        long abi = syscall(__NR_landlock_create_ruleset, NULL, (size_t)0,
                           (uint32_t)LANDLOCK_CREATE_RULESET_VERSION);
        if (abi > 0) {
            caps.landlock_abi_version = (int)abi;
        }
    }
#endif
#elif defined(__APPLE__)
    caps.seatbelt_supported = 1;
#elif defined(_WIN32)
    caps.win32_job_supported = 1;
#endif
    return caps;
}

/* =========================================================================
 * Portable SBPL (macOS Seatbelt) Profile Builder
 * Kept platform-independent so SBPL generation and parameter construction
 * can be unit-tested on any host OS while executed on macOS.
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} isurus_sb_buf_t;

static inline int isurus_sb_buf_append(isurus_sb_buf_t *b, const char *s) {
    size_t slen = strlen(s);
    if (slen > ((size_t)-1) - b->len - 1U) {
        return -1;
    }
    size_t need = b->len + slen + 1U;
    if (need > b->cap) {
        size_t new_cap = b->cap == 0U ? 512U : b->cap;
        while (new_cap < need) {
            if (new_cap > ((size_t)-1) / 2U) {
                return -1;
            }
            new_cap *= 2U;
        }
        char *next = (char *)realloc(b->data, new_cap);
        if (!next) {
            return -1;
        }
        b->data = next;
        b->cap = new_cap;
    }
    memcpy(b->data + b->len, s, slen + 1U);
    b->len += slen;
    return 0;
}

static inline char *isurus_sb_strdup(const char *s) {
    size_t n = strlen(s) + 1U;
    char *copy = (char *)malloc(n);
    if (copy) {
        memcpy(copy, s, n);
    }
    return copy;
}

static inline void isurus_sb_free_params(char **params, size_t count) {
    if (!params) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(params[i]);
    }
    free(params);
}

/* Builds a Seatbelt SBPL (version 1) profile string and NULL-terminated
 * parameter array (`key, value, ..., NULL`) so user paths are bound via
 * `(param "RO_i")` / `(param "RW_i")` without any SBPL string interpolation.
 *
 * Caller frees `*out_profile` via `free()` and `*out_params` via
 * `isurus_sb_free_params(*out_params, *out_param_strs)`.
 */
static inline int isurus_sandbox_build_seatbelt_profile(
    uint32_t allow_mask,
    const char *const *ro_paths, size_t ro_count,
    const char *const *rw_paths, size_t rw_count,
    char **out_profile,
    char ***out_params,
    size_t *out_param_strs) {
    if (!out_profile || !out_params || !out_param_strs) {
        return ISURUS_SANDBOX_ERR_ARGS;
    }
    *out_profile = NULL;
    *out_params = NULL;
    *out_param_strs = 0U;

    if ((ro_count > 0U && !ro_paths) || (rw_count > 0U && !rw_paths)) {
        return ISURUS_SANDBOX_ERR_ARGS;
    }
    if (ro_count > 4096U || rw_count > 4096U) {
        return ISURUS_SANDBOX_ERR_ARGS;
    }

    isurus_sb_buf_t buf;
    buf.data = NULL;
    buf.len = 0U;
    buf.cap = 0U;

    size_t total_paths = ro_count + rw_count;
    size_t param_slots = total_paths * 2U + 1U;
    char **params = (char **)calloc(param_slots, sizeof(char *));
    if (!params) {
        return ISURUS_SANDBOX_ERR_SEATBELT;
    }
    size_t p_idx = 0U;

    if (isurus_sb_buf_append(&buf, "(version 1)\n(allow default)\n") != 0) {
        goto fail;
    }

    if ((allow_mask & ISURUS_SANDBOX_ALLOW_NET) == 0U) {
        if (isurus_sb_buf_append(&buf, "(deny network*)\n") != 0) {
            goto fail;
        }
    }

    if ((allow_mask & ISURUS_SANDBOX_ALLOW_PROC) == 0U) {
        if (isurus_sb_buf_append(&buf, "(deny process-exec*)\n(deny process-fork)\n") != 0) {
            goto fail;
        }
    }

    if (total_paths > 0U) {
        if (isurus_sb_buf_append(
                &buf,
                "(deny file-write*)\n"
                "(allow file-write*\n"
                "  (literal \"/dev/null\")\n"
                "  (literal \"/dev/zero\")\n"
                "  (literal \"/dev/stdout\")\n"
                "  (literal \"/dev/stderr\")\n"
                "  (literal \"/dev/tty\"))\n"
                "(deny file-read-data)\n"
                "(allow file-read-data\n"
                "  (subpath \"/System\")\n"
                "  (subpath \"/usr/lib\")\n"
                "  (subpath \"/usr/share\")\n"
                "  (subpath \"/Library\")\n"
                "  (subpath \"/dev\")\n"
                "  (subpath \"/private/var/db/dyld\")\n"
                "  (literal \"/private/etc/localtime\"))\n") != 0) {
            goto fail;
        }

        for (size_t i = 0; i < ro_count; i++) {
            if (!ro_paths[i] || ro_paths[i][0] == '\0') {
                free(buf.data);
                isurus_sb_free_params(params, p_idx);
                return ISURUS_SANDBOX_ERR_ARGS;
            }
            char key[32];
            char rule[128];
            (void)snprintf(key, sizeof(key), "RO_%lu", (unsigned long)i);
            (void)snprintf(
                rule, sizeof(rule),
                "(allow file-read* (subpath (param \"%s\")) (literal (param \"%s\")))\n",
                key, key);
            if (isurus_sb_buf_append(&buf, rule) != 0) {
                goto fail;
            }
            const char *val_src = ro_paths[i];
#if defined(__APPLE__)
            char resolved[PATH_MAX];
            if (realpath(ro_paths[i], resolved) != NULL) {
                val_src = resolved;
            }
#endif
            params[p_idx] = isurus_sb_strdup(key);
            if (!params[p_idx]) {
                goto fail;
            }
            p_idx++;
            params[p_idx] = isurus_sb_strdup(val_src);
            if (!params[p_idx]) {
                goto fail;
            }
            p_idx++;
        }

        for (size_t i = 0; i < rw_count; i++) {
            if (!rw_paths[i] || rw_paths[i][0] == '\0') {
                free(buf.data);
                isurus_sb_free_params(params, p_idx);
                return ISURUS_SANDBOX_ERR_ARGS;
            }
            char key[32];
            char rule[144];
            (void)snprintf(key, sizeof(key), "RW_%lu", (unsigned long)i);
            (void)snprintf(
                rule, sizeof(rule),
                "(allow file-read* file-write* (subpath (param \"%s\")) (literal (param \"%s\")))\n",
                key, key);
            if (isurus_sb_buf_append(&buf, rule) != 0) {
                goto fail;
            }
            const char *val_src = rw_paths[i];
#if defined(__APPLE__)
            char resolved[PATH_MAX];
            if (realpath(rw_paths[i], resolved) != NULL) {
                val_src = resolved;
            }
#endif
            params[p_idx] = isurus_sb_strdup(key);
            if (!params[p_idx]) {
                goto fail;
            }
            p_idx++;
            params[p_idx] = isurus_sb_strdup(val_src);
            if (!params[p_idx]) {
                goto fail;
            }
            p_idx++;
        }
    }

    params[p_idx] = NULL;
    *out_profile = buf.data;
    *out_params = params;
    *out_param_strs = p_idx;
    return ISURUS_SANDBOX_OK;

fail:
    free(buf.data);
    isurus_sb_free_params(params, p_idx);
    return ISURUS_SANDBOX_ERR_SEATBELT;
}

#if defined(__APPLE__)
static inline int isurus_sandbox_apply_seatbelt(
    uint32_t allow_mask,
    const char *const *ro_paths, size_t ro_count,
    const char *const *rw_paths, size_t rw_count,
    int strict) {
    char *profile = NULL;
    char **params = NULL;
    size_t param_strs = 0U;
    int build_rc = isurus_sandbox_build_seatbelt_profile(
        allow_mask, ro_paths, ro_count, rw_paths, rw_count,
        &profile, &params, &param_strs);
    if (build_rc != ISURUS_SANDBOX_OK) {
        return build_rc;
    }

    char *errbuf = NULL;
    int rc = sandbox_init_with_parameters(
        profile, (uint64_t)0, (const char *const *)params, &errbuf);
    free(profile);
    isurus_sb_free_params(params, param_strs);
    if (rc != 0) {
        if (errbuf) {
            sandbox_free_error(errbuf);
        }
        return strict ? ISURUS_SANDBOX_ERR_SEATBELT : ISURUS_SANDBOX_OK;
    }
    return ISURUS_SANDBOX_OK;
}
#endif

#if defined(_WIN32)
typedef BOOL (WINAPI *isurus_set_mitigation_fn)(int, PVOID, SIZE_T);
typedef BOOL (WINAPI *isurus_open_proc_token_fn)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *isurus_adjust_tok_priv_fn)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);

static inline int isurus_sandbox_apply_win32(uint32_t allow_mask, int strict) {
    /* Retain the Job Object handle for the process lifetime so job limits stay active. */
    static HANDLE isurus_win32_job_handle = NULL;

    /* 1. Create and configure a Win32 Job Object */
    HANDLE job = CreateJobObjectA(NULL, NULL);
    if (job == NULL) {
        return strict ? ISURUS_SANDBOX_ERR_WIN32 : ISURUS_SANDBOX_OK;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext;
    memset(&ext, 0, sizeof(ext));
    ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if ((allow_mask & ISURUS_SANDBOX_ALLOW_PROC) == 0U) {
        /* ActiveProcessLimit = 1 blocks any child process creation in the NT kernel. */
        ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = 1U;
    }
    if (ext.BasicLimitInformation.LimitFlags != 0U) {
        if (!SetInformationJobObject(
                job, JobObjectExtendedLimitInformation, &ext, (DWORD)sizeof(ext))) {
            CloseHandle(job);
            return strict ? ISURUS_SANDBOX_ERR_WIN32 : ISURUS_SANDBOX_OK;
        }
    }

    JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
    memset(&ui, 0, sizeof(ui));
    ui.UIRestrictionsClass =
        JOB_OBJECT_UILIMIT_DESKTOP |
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
        JOB_OBJECT_UILIMIT_EXITWINDOWS |
        JOB_OBJECT_UILIMIT_GLOBALATOMS |
        JOB_OBJECT_UILIMIT_HANDLES |
        JOB_OBJECT_UILIMIT_READCLIPBOARD |
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
    (void)SetInformationJobObject(
        job, JobObjectBasicUIRestrictions, &ui, (DWORD)sizeof(ui));

    if (!AssignProcessToJobObject(job, GetCurrentProcess())) {
        CloseHandle(job);
        return strict ? ISURUS_SANDBOX_ERR_WIN32 : ISURUS_SANDBOX_OK;
    }
    isurus_win32_job_handle = job;
    (void)isurus_win32_job_handle;

    /* 2. Apply Win32 Process Mitigation Policies (Windows 8 / 10 1709+) */
    HMODULE h_k32 = GetModuleHandleA("kernel32.dll");
    if (h_k32 != NULL) {
        FARPROC raw_mit = GetProcAddress(h_k32, "SetProcessMitigationPolicy");
        if (raw_mit != NULL) {
            isurus_set_mitigation_fn set_mit = NULL;
            memcpy(&set_mit, &raw_mit, sizeof(set_mit));

            /* ProcessImageLoadPolicy (10): block remote UNC/SMB & low-integrity DLL loads */
            if ((allow_mask & ISURUS_SANDBOX_ALLOW_NET) == 0U) {
                DWORD img_flags = 0x1U | 0x2U; /* NoRemoteImages | NoLowMandatoryLabelImages */
                (void)set_mit(10, &img_flags, sizeof(img_flags));
            }
            /* ProcessStrictHandleCheckPolicy (3): trap invalid handle use */
            {
                DWORD handle_flags = 0x1U | 0x2U; /* RaiseExceptionOnInvalidHandleReference | PermanentlyEnabled */
                (void)set_mit(3, &handle_flags, sizeof(handle_flags));
            }
            /* ProcessDynamicCodePolicy (2): prohibit JIT/dynamic code generation without FFI */
            {
                DWORD dyn_flags = 0x1U; /* ProhibitDynamicCode */
                (void)set_mit(2, &dyn_flags, sizeof(dyn_flags));
            }
            /* ProcessChildProcessPolicy (13): kernel-level NoChildProcessCreation */
            if ((allow_mask & ISURUS_SANDBOX_ALLOW_PROC) == 0U) {
                DWORD child_flags = 0x1U; /* NoChildProcessCreation */
                (void)set_mit(13, &child_flags, sizeof(child_flags));
            }
        }
    }

    /* 3. Strip all enabled privileges from the process access token (advapi32.dll) */
    HMODULE h_adv = GetModuleHandleA("advapi32.dll");
    if (h_adv == NULL) {
        h_adv = LoadLibraryA("advapi32.dll");
    }
    if (h_adv != NULL) {
        FARPROC raw_open = GetProcAddress(h_adv, "OpenProcessToken");
        FARPROC raw_adj = GetProcAddress(h_adv, "AdjustTokenPrivileges");
        if (raw_open != NULL && raw_adj != NULL) {
            isurus_open_proc_token_fn open_tok = NULL;
            isurus_adjust_tok_priv_fn adj_tok = NULL;
            memcpy(&open_tok, &raw_open, sizeof(open_tok));
            memcpy(&adj_tok, &raw_adj, sizeof(adj_tok));
            HANDLE tok = NULL;
            if (open_tok(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
                (void)adj_tok(tok, TRUE, NULL, 0U, NULL, NULL);
                CloseHandle(tok);
            }
        }
    }

    return ISURUS_SANDBOX_OK;
}
#endif

/* Installs OS-level capability restrictions:
 *   - Linux:   prctl(PR_SET_NO_NEW_PRIVS) + seccomp-bpf (EPERM on net/proc, KILL on foreign arch)
 *   - macOS:   Apple Seatbelt (sandbox_init_with_parameters)
 *   - Windows: Win32 Job Object + Process Mitigation Policy + Token Privilege Drop
 *
 * If `strict` is non-zero, returns an error code on unsupported platforms or enforcement failure;
 * if `strict` is 0, degrades gracefully with ISURUS_SANDBOX_OK.
 */
static inline int isurus_sandbox_apply_seccomp(uint32_t allow_mask, int strict) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#if defined(__x86_64__)
    const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#endif
    enum { ISURUS_SECCOMP_MAX_INSNS = 96 };
    struct sock_filter prog[ISURUS_SECCOMP_MAX_INSNS];
    unsigned short len = 0;
    struct sock_fprog fprog;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return ISURUS_SANDBOX_ERR_PRCTL;
    }

#define ISURUS_BPF_DENY_SYSCALL(nr_val)                                                   \
    do {                                                                                  \
        if ((unsigned int)len + 2U >= (unsigned int)ISURUS_SECCOMP_MAX_INSNS) {           \
            return ISURUS_SANDBOX_ERR_SECCOMP;                                            \
        }                                                                                 \
        prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,             \
                                                   (uint32_t)(nr_val), 0, 1);             \
        prog[len++] = (struct sock_filter)BPF_STMT(                                       \
            BPF_RET | BPF_K,                                                              \
            SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA));                    \
    } while (0)

    /* 1. Validate syscall architecture to block 32-bit compat ABI bypass */
    prog[len++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                               (uint32_t)offsetof(struct seccomp_data, arch));
    prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0);
    prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    /* 2. Load syscall number */
    prog[len++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                               (uint32_t)offsetof(struct seccomp_data, nr));

    /* 3. Deny networking syscalls unless ISURUS_SANDBOX_ALLOW_NET is granted */
    if ((allow_mask & ISURUS_SANDBOX_ALLOW_NET) == 0U) {
#ifdef __NR_socket
        ISURUS_BPF_DENY_SYSCALL(__NR_socket);
#endif
#ifdef __NR_socketpair
        ISURUS_BPF_DENY_SYSCALL(__NR_socketpair);
#endif
#ifdef __NR_connect
        ISURUS_BPF_DENY_SYSCALL(__NR_connect);
#endif
#ifdef __NR_bind
        ISURUS_BPF_DENY_SYSCALL(__NR_bind);
#endif
#ifdef __NR_listen
        ISURUS_BPF_DENY_SYSCALL(__NR_listen);
#endif
#ifdef __NR_accept
        ISURUS_BPF_DENY_SYSCALL(__NR_accept);
#endif
#ifdef __NR_accept4
        ISURUS_BPF_DENY_SYSCALL(__NR_accept4);
#endif
#ifdef __NR_sendto
        ISURUS_BPF_DENY_SYSCALL(__NR_sendto);
#endif
#ifdef __NR_recvfrom
        ISURUS_BPF_DENY_SYSCALL(__NR_recvfrom);
#endif
#ifdef __NR_sendmsg
        ISURUS_BPF_DENY_SYSCALL(__NR_sendmsg);
#endif
#ifdef __NR_recvmsg
        ISURUS_BPF_DENY_SYSCALL(__NR_recvmsg);
#endif
    }

    /* 4. Deny process execution / tracing / memfd unless ISURUS_SANDBOX_ALLOW_PROC is granted
     *    (Note: clone/clone3 remain permitted for in-process pthread_create worker threads). */
    if ((allow_mask & ISURUS_SANDBOX_ALLOW_PROC) == 0U) {
#ifdef __NR_execve
        ISURUS_BPF_DENY_SYSCALL(__NR_execve);
#endif
#ifdef __NR_execveat
        ISURUS_BPF_DENY_SYSCALL(__NR_execveat);
#endif
#ifdef __NR_fork
        ISURUS_BPF_DENY_SYSCALL(__NR_fork);
#endif
#ifdef __NR_vfork
        ISURUS_BPF_DENY_SYSCALL(__NR_vfork);
#endif
#ifdef __NR_ptrace
        ISURUS_BPF_DENY_SYSCALL(__NR_ptrace);
#endif
#ifdef __NR_pidfd_open
        ISURUS_BPF_DENY_SYSCALL(__NR_pidfd_open);
#endif
#ifdef __NR_memfd_create
        ISURUS_BPF_DENY_SYSCALL(__NR_memfd_create);
#endif
    }

    /* 5. Deny io_uring bypass surface whenever either Net or Proc is restricted */
    if ((allow_mask & ISURUS_SANDBOX_ALLOW_NET) == 0U ||
        (allow_mask & ISURUS_SANDBOX_ALLOW_PROC) == 0U) {
#ifdef __NR_io_uring_setup
        ISURUS_BPF_DENY_SYSCALL(__NR_io_uring_setup);
#endif
#ifdef __NR_io_uring_enter
        ISURUS_BPF_DENY_SYSCALL(__NR_io_uring_enter);
#endif
#ifdef __NR_io_uring_register
        ISURUS_BPF_DENY_SYSCALL(__NR_io_uring_register);
#endif
    }

#undef ISURUS_BPF_DENY_SYSCALL

    /* 6. Allow remaining syscalls */
    if ((unsigned int)len >= (unsigned int)ISURUS_SECCOMP_MAX_INSNS) {
        return ISURUS_SANDBOX_ERR_SECCOMP;
    }
    prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    fprog.len = len;
    fprog.filter = prog;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) != 0) {
        return strict ? ISURUS_SANDBOX_ERR_SECCOMP : ISURUS_SANDBOX_OK;
    }
    return ISURUS_SANDBOX_OK;
#elif defined(__APPLE__)
    return isurus_sandbox_apply_seatbelt(allow_mask, NULL, 0U, NULL, 0U, strict);
#elif defined(_WIN32)
    return isurus_sandbox_apply_win32(allow_mask, strict);
#else
    (void)allow_mask;
    return strict ? ISURUS_SANDBOX_ERR_UNSUPPORTED : ISURUS_SANDBOX_OK;
#endif
}

/* Filesystem path allowlist restriction:
 *   - Linux 5.13+: Landlock LSM (`ro_paths` read-only, `rw_paths` read-write)
 *   - macOS:       Apple Seatbelt parameterized path allowlist
 *   - Windows:     Validates arguments; returns ISURUS_SANDBOX_ERR_UNSUPPORTED in strict mode
 *                  (Win32 has no in-process path allowlist without AppContainer re-exec).
 *
 * NOTE: On macOS, Seatbelt can only be initialized once per process. Prefer calling
 * `isurus_sandbox_apply(...)` to enforce both capability restrictions and path allowlists
 * in a single atomic kernel transition across all 3 OSes.
 */
static inline int isurus_sandbox_apply_landlock(
    const char *const *ro_paths, size_t ro_count,
    const char *const *rw_paths, size_t rw_count,
    int strict) {
#if defined(__linux__) && defined(ISURUS_HAS_LANDLOCK_HEADER) && \
    defined(__NR_landlock_create_ruleset) && defined(__NR_landlock_add_rule) && \
    defined(__NR_landlock_restrict_self)
    long abi = syscall(__NR_landlock_create_ruleset, NULL, (size_t)0,
                       (uint32_t)LANDLOCK_CREATE_RULESET_VERSION);
    if (abi <= 0) {
        return strict ? ISURUS_SANDBOX_ERR_UNSUPPORTED : ISURUS_SANDBOX_OK;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return ISURUS_SANDBOX_ERR_PRCTL;
    }

    uint64_t ro_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    uint64_t rw_access = ro_access |
                         LANDLOCK_ACCESS_FS_WRITE_FILE |
                         LANDLOCK_ACCESS_FS_REMOVE_FILE |
                         LANDLOCK_ACCESS_FS_MAKE_REG |
                         LANDLOCK_ACCESS_FS_MAKE_DIR;
    uint64_t handled_fs = rw_access;
#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        rw_access |= LANDLOCK_ACCESS_FS_REFER;
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        rw_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 5) {
        handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
#endif

    struct landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = handled_fs;
    int ruleset_fd = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), (uint32_t)0);
    if (ruleset_fd < 0) {
        return strict ? ISURUS_SANDBOX_ERR_LANDLOCK : ISURUS_SANDBOX_OK;
    }

    for (size_t i = 0; i < ro_count; i++) {
        if (!ro_paths || !ro_paths[i]) {
            close(ruleset_fd);
            return ISURUS_SANDBOX_ERR_ARGS;
        }
        int fd = open(ro_paths[i], O_PATH | O_CLOEXEC);
        if (fd < 0) {
            close(ruleset_fd);
            return ISURUS_SANDBOX_ERR_LANDLOCK;
        }
        struct landlock_path_beneath_attr path_attr;
        path_attr.allowed_access = ro_access;
        path_attr.parent_fd = fd;
        long rc = syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, (uint32_t)0);
        close(fd);
        if (rc != 0) {
            close(ruleset_fd);
            return ISURUS_SANDBOX_ERR_LANDLOCK;
        }
    }

    for (size_t i = 0; i < rw_count; i++) {
        if (!rw_paths || !rw_paths[i]) {
            close(ruleset_fd);
            return ISURUS_SANDBOX_ERR_ARGS;
        }
        int fd = open(rw_paths[i], O_PATH | O_CLOEXEC);
        if (fd < 0) {
            close(ruleset_fd);
            return ISURUS_SANDBOX_ERR_LANDLOCK;
        }
        struct landlock_path_beneath_attr path_attr;
        path_attr.allowed_access = rw_access;
        path_attr.parent_fd = fd;
        long rc = syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, (uint32_t)0);
        close(fd);
        if (rc != 0) {
            close(ruleset_fd);
            return ISURUS_SANDBOX_ERR_LANDLOCK;
        }
    }

    if (syscall(__NR_landlock_restrict_self, ruleset_fd, (uint32_t)0) != 0) {
        close(ruleset_fd);
        return strict ? ISURUS_SANDBOX_ERR_LANDLOCK : ISURUS_SANDBOX_OK;
    }
    close(ruleset_fd);
    return ISURUS_SANDBOX_OK;
#elif defined(__APPLE__)
    return isurus_sandbox_apply_seatbelt(
        ISURUS_SANDBOX_ALLOW_FS_READ | ISURUS_SANDBOX_ALLOW_FS_WRITE |
        ISURUS_SANDBOX_ALLOW_NET | ISURUS_SANDBOX_ALLOW_PROC,
        ro_paths, ro_count, rw_paths, rw_count, strict);
#elif defined(_WIN32)
    for (size_t i = 0; i < ro_count; i++) {
        if (!ro_paths || !ro_paths[i]) {
            return ISURUS_SANDBOX_ERR_ARGS;
        }
    }
    for (size_t i = 0; i < rw_count; i++) {
        if (!rw_paths || !rw_paths[i]) {
            return ISURUS_SANDBOX_ERR_ARGS;
        }
    }
    return strict ? ISURUS_SANDBOX_ERR_UNSUPPORTED : ISURUS_SANDBOX_OK;
#else
    (void)ro_paths;
    (void)ro_count;
    (void)rw_paths;
    (void)rw_count;
    return strict ? ISURUS_SANDBOX_ERR_UNSUPPORTED : ISURUS_SANDBOX_OK;
#endif
}

/* Unified Cross-OS Sandbox Entry Point.
 * Applies both capability restrictions (`allow_mask`) and optional filesystem
 * allowlists (`ro_paths` / `rw_paths`) in the optimal order for each host OS:
 *   - Linux:   Landlock LSM (if paths given) followed by seccomp-bpf
 *   - macOS:   Single atomic Seatbelt profile via sandbox_init_with_parameters
 *   - Windows: Job Object + Process Mitigation Policy + Token Privilege Drop
 *              (fails closed if strict && path allowlists requested)
 */
static inline int isurus_sandbox_apply(
    uint32_t allow_mask,
    const char *const *ro_paths, size_t ro_count,
    const char *const *rw_paths, size_t rw_count,
    int strict) {
#if defined(__linux__)
    if (ro_count > 0U || rw_count > 0U) {
        int ll_rc = isurus_sandbox_apply_landlock(ro_paths, ro_count, rw_paths, rw_count, strict);
        if (ll_rc != ISURUS_SANDBOX_OK && strict) {
            return ll_rc;
        }
    }
    return isurus_sandbox_apply_seccomp(allow_mask, strict);
#elif defined(__APPLE__)
    return isurus_sandbox_apply_seatbelt(allow_mask, ro_paths, ro_count, rw_paths, rw_count, strict);
#elif defined(_WIN32)
    int w_rc = isurus_sandbox_apply_win32(allow_mask, strict);
    if (w_rc != ISURUS_SANDBOX_OK && strict) {
        return w_rc;
    }
    if (ro_count > 0U || rw_count > 0U) {
        return isurus_sandbox_apply_landlock(ro_paths, ro_count, rw_paths, rw_count, strict);
    }
    return ISURUS_SANDBOX_OK;
#else
    (void)allow_mask;
    (void)ro_paths;
    (void)ro_count;
    (void)rw_paths;
    (void)rw_count;
    return strict ? ISURUS_SANDBOX_ERR_UNSUPPORTED : ISURUS_SANDBOX_OK;
#endif
}


/* Cross-platform fail-closed FS path allowlist verifier (used on Windows and as defense-in-depth).
 * Rejects path traversal (`..`), UNC/device prefixes (`\\?\`, `\\\\`), and any path
 * outside the configured read-only (`ro_paths`) or read-write (`rw_paths`) roots.
 */
static inline int isurus_sandbox_path_has_traversal(const char *path) {
    if (!path || path[0] == '\0') {
        return 1;
    }
    if ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/')) {
        return 1;
    }
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.' &&
            (p[2] == '\0' || p[2] == '/' || p[2] == '\\') &&
            (p == path || p[-1] == '/' || p[-1] == '\\')) {
            return 1;
        }
        p++;
    }
    return 0;
}

static inline int isurus_sandbox_path_matches_root(const char *path, const char *root) {
    if (!path || !root || root[0] == '\0') {
        return 0;
    }
    size_t rlen = strlen(root);
    while (rlen > 1U && (root[rlen - 1U] == '/' || root[rlen - 1U] == '\\')) {
        rlen--;
    }
    if (strncmp(path, root, rlen) != 0) {
        return 0;
    }
    char next = path[rlen];
    return (next == '\0' || next == '/' || next == '\\') ? 1 : 0;
}

static inline int isurus_sandbox_check_fs_path(
    const char *path,
    int want_write,
    const char *const *ro_paths, size_t ro_count,
    const char *const *rw_paths, size_t rw_count) {
    if (isurus_sandbox_path_has_traversal(path)) {
        return 0;
    }
    for (size_t i = 0; i < rw_count; i++) {
        if (rw_paths && rw_paths[i] && isurus_sandbox_path_matches_root(path, rw_paths[i])) {
            return 1;
        }
    }
    if (!want_write) {
        for (size_t i = 0; i < ro_count; i++) {
            if (ro_paths && ro_paths[i] && isurus_sandbox_path_matches_root(path, ro_paths[i])) {
                return 1;
            }
        }
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_OS_SANDBOX_H */
