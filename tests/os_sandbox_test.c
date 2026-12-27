/* Verification test for runtime/isurus_os_sandbox.h (Linux seccomp-bpf + Landlock LSM). */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(__linux__)
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "isurus_os_sandbox.h"

static int failures = 0;

static void check(const char *name, int cond) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    } else {
        printf("PASS: %s\n", name);
    }
}

#if defined(__linux__)
static int run_in_child(int (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int rc = fn();
        _exit(rc);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (!WIFEXITED(status)) return -2;
    return WEXITSTATUS(status);
}

static int child_deny_net_and_proc(void) {
    if (isurus_sandbox_apply_seccomp(ISURUS_SANDBOX_ALLOW_NONE, 1) != ISURUS_SANDBOX_OK) {
        return 10;
    }
    errno = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0 || errno != EPERM) {
        if (fd >= 0) close(fd);
        return 11;
    }
    errno = 0;
    char *argv[] = { (char *)"/bin/true", NULL };
    char *envp[] = { NULL };
    if (execve("/bin/true", argv, envp) == 0 || errno != EPERM) {
        return 12;
    }
    return 0;
}

static int child_allow_net_deny_proc(void) {
    if (isurus_sandbox_apply_seccomp(ISURUS_SANDBOX_ALLOW_NET, 1) != ISURUS_SANDBOX_OK) {
        return 20;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 21;
    }
    close(fd);
    errno = 0;
    char *argv[] = { (char *)"/bin/true", NULL };
    char *envp[] = { NULL };
    if (execve("/bin/true", argv, envp) == 0 || errno != EPERM) {
        return 22;
    }
    return 0;
}
#endif

int main(void) {
    isurus_sandbox_caps_t caps = isurus_sandbox_probe();
    printf("OS Sandbox Probe: seccomp=%d landlock_abi=%d\n",
           caps.seccomp_supported, caps.landlock_abi_version);

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    if (caps.seccomp_supported) {
        check("seccomp_allow_none_blocks_net_and_proc", run_in_child(child_deny_net_and_proc) == 0);
        check("seccomp_allow_net_permits_socket_blocks_proc", run_in_child(child_allow_net_deny_proc) == 0);
    } else {
        check("seccomp_graceful_fallback", isurus_sandbox_apply_seccomp(ISURUS_SANDBOX_ALLOW_NONE, 0) == ISURUS_SANDBOX_OK);
    }
#else
    check("non_linux_strict_unsupported", isurus_sandbox_apply_seccomp(ISURUS_SANDBOX_ALLOW_NONE, 1) == ISURUS_SANDBOX_ERR_UNSUPPORTED);
    check("non_linux_advisory_ok", isurus_sandbox_apply_seccomp(ISURUS_SANDBOX_ALLOW_NONE, 0) == ISURUS_SANDBOX_OK);
#endif

    if (failures > 0) {
        fprintf(stderr, "OS SANDBOX TEST FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("ALL OS SANDBOX TESTS PASSED\n");
    return 0;
}
