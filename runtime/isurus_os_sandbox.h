/* Isurus OS-Level Capability Sandbox (Linux seccomp-bpf + Landlock LSM)
 *
 * Enforces kernel-level syscall and filesystem restrictions to back Isurus's
 * static `uses [FFI, Proc, Net, FS]` capability model at the OS boundary so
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

typedef struct {
    int seccomp_supported;
    int landlock_abi_version; /* >= 1 if kernel supports Landlock, 0 otherwise */
} isurus_sandbox_caps_t;

static inline isurus_sandbox_caps_t isurus_sandbox_probe(void) {
    isurus_sandbox_caps_t caps;
    caps.seccomp_supported = 0;
    caps.landlock_abi_version = 0;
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
#endif
    return caps;
}

/* Installs a kernel seccomp-bpf filter denying disallowed capability syscalls
 * with EPERM (and killing the process on foreign ABI/arch syscall spoofing).
 *
 * If `strict` is non-zero, returns ISURUS_SANDBOX_ERR_UNSUPPORTED on platforms
 * without seccomp-bpf support; if `strict` is 0, degrades gracefully with OK.
 */
static inline int isurus_sandbox_apply_seccomp(uint32_t allow_mask, int strict) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#if defined(__x86_64__)
    const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#endif
    struct sock_filter prog[32];
    unsigned short len = 0;
    struct sock_fprog fprog;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return ISURUS_SANDBOX_ERR_PRCTL;
    }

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
        prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_socket, 0, 1);
        prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA));
#endif
#ifdef __NR_connect
        prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_connect, 0, 1);
        prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA));
#endif
#ifdef __NR_bind
        prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_bind, 0, 1);
        prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA));
#endif
#ifdef __NR_listen
        prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_listen, 0, 1);
        prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA));
#endif
    }

    /* 4. Deny process execution unless ISURUS_SANDBOX_ALLOW_PROC is granted */
    if ((allow_mask & ISURUS_SANDBOX_ALLOW_PROC) == 0U) {
#ifdef __NR_execve
        prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_execve, 0, 1);
        prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA));
#endif
#ifdef __NR_execveat
        prog[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_execveat, 0, 1);
        prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA));
#endif
    }

    /* 5. Allow remaining syscalls */
    prog[len++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    fprog.len = len;
    fprog.filter = prog;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) != 0) {
        return strict ? ISURUS_SANDBOX_ERR_SECCOMP : ISURUS_SANDBOX_OK;
    }
    return ISURUS_SANDBOX_OK;
#else
    (void)allow_mask;
    return strict ? ISURUS_SANDBOX_ERR_UNSUPPORTED : ISURUS_SANDBOX_OK;
#endif
}

/* Optional Landlock LSM filesystem path restriction (Linux 5.13+).
 * Restricts filesystem access to `ro_paths` (read-only) and `rw_paths` (read-write).
 * Returns ISURUS_SANDBOX_OK on success, or ISURUS_SANDBOX_ERR_UNSUPPORTED when
 * the host kernel does not expose Landlock (unless strict == 0).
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

    struct landlock_ruleset_attr attr;
    attr.handled_access_fs = rw_access;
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
#else
    (void)ro_paths;
    (void)ro_count;
    (void)rw_paths;
    (void)rw_count;
    return strict ? ISURUS_SANDBOX_ERR_UNSUPPORTED : ISURUS_SANDBOX_OK;
#endif
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_OS_SANDBOX_H */
