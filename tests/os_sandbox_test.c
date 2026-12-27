/* Verification test for runtime/isurus_os_sandbox.h
 * Covers:
 *   - Linux:   seccomp-bpf + Landlock LSM + unified isurus_sandbox_apply
 *   - macOS:   Apple Seatbelt (sandbox_init_with_parameters)
 *   - Windows: Win32 Job Object + Process Mitigation Policy + Token Privilege Drop
 *   - All OS:  SBPL profile builder & parameter injection safety
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__)
#include <arpa/inet.h>
#include <netinet/in.h>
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

static void test_seatbelt_sbpl_builder(void) {
    char *profile = NULL;
    char **params = NULL;
    size_t param_strs = 0U;

    /* 1. ALLOW_NONE emits network and process denials */
    int rc = isurus_sandbox_build_seatbelt_profile(
        ISURUS_SANDBOX_ALLOW_NONE, NULL, 0U, NULL, 0U,
        &profile, &params, &param_strs);
    check("sbpl_allow_none_rc", rc == ISURUS_SANDBOX_OK && profile != NULL && params != NULL);
    if (profile) {
        check("sbpl_allow_none_version", strstr(profile, "(version 1)") != NULL);
        check("sbpl_allow_none_deny_net", strstr(profile, "(deny network*)") != NULL);
        check("sbpl_allow_none_deny_exec", strstr(profile, "(deny process-exec*)") != NULL);
        check("sbpl_allow_none_deny_fork", strstr(profile, "(deny process-fork)") != NULL);
        check("sbpl_allow_none_no_fs_deny", strstr(profile, "(deny file-write*)") == NULL);
    }
    check("sbpl_allow_none_empty_params", param_strs == 0U && params != NULL && params[0] == NULL);
    free(profile);
    isurus_sb_free_params(params, param_strs);

    /* 2. ALLOW_NET | ALLOW_PROC omits network/proc denials */
    profile = NULL;
    params = NULL;
    param_strs = 0U;
    rc = isurus_sandbox_build_seatbelt_profile(
        ISURUS_SANDBOX_ALLOW_NET | ISURUS_SANDBOX_ALLOW_PROC, NULL, 0U, NULL, 0U,
        &profile, &params, &param_strs);
    check("sbpl_allow_net_proc_rc", rc == ISURUS_SANDBOX_OK && profile != NULL);
    if (profile) {
        check("sbpl_allow_net_proc_no_net_deny", strstr(profile, "(deny network*)") == NULL);
        check("sbpl_allow_net_proc_no_exec_deny", strstr(profile, "(deny process-exec*)") == NULL);
    }
    free(profile);
    isurus_sb_free_params(params, param_strs);

    /* 3. RO/RW paths use (param "RO_0") / (param "RW_0") safely without SBPL interpolation */
    const char *ro[] = { "/etc/isurus\"injected)(allow default)" };
    const char *rw[] = { "/tmp/isurus_rw_dir" };
    profile = NULL;
    params = NULL;
    param_strs = 0U;
    rc = isurus_sandbox_build_seatbelt_profile(
        ISURUS_SANDBOX_ALLOW_NONE, ro, 1U, rw, 1U,
        &profile, &params, &param_strs);
    check("sbpl_paths_rc", rc == ISURUS_SANDBOX_OK && profile != NULL && params != NULL);
    if (profile && params) {
        check("sbpl_paths_deny_write", strstr(profile, "(deny file-write*)") != NULL);
        check("sbpl_paths_deny_read", strstr(profile, "(deny file-read-data)") != NULL);
        check("sbpl_paths_param_ro0", strstr(profile, "(param \"RO_0\")") != NULL);
        check("sbpl_paths_param_rw0", strstr(profile, "(param \"RW_0\")") != NULL);
        check("sbpl_paths_no_raw_injection", strstr(profile, "injected") == NULL);
        check("sbpl_paths_param_count", param_strs == 4U && params[4] == NULL);
        check("sbpl_paths_param_ro_kv",
              strcmp(params[0], "RO_0") == 0 && strcmp(params[1], ro[0]) == 0);
        check("sbpl_paths_param_rw_key", strcmp(params[2], "RW_0") == 0);
    }
    free(profile);
    isurus_sb_free_params(params, param_strs);

    /* 4. Reject NULL / empty path entries */
    const char *bad_ro[] = { "" };
    rc = isurus_sandbox_build_seatbelt_profile(
        ISURUS_SANDBOX_ALLOW_NONE, bad_ro, 1U, NULL, 0U,
        &profile, &params, &param_strs);
    check("sbpl_reject_empty_path", rc == ISURUS_SANDBOX_ERR_ARGS);
}

#if defined(__linux__) || defined(__APPLE__)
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
#endif

#if defined(__linux__)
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

static int child_unified_apply_deny_all(void) {
    if (isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NONE, NULL, 0U, NULL, 0U, 1) != ISURUS_SANDBOX_OK) {
        return 30;
    }
    errno = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0 || errno != EPERM) {
        if (fd >= 0) close(fd);
        return 31;
    }
    errno = 0;
    char *argv[] = { (char *)"/bin/true", NULL };
    char *envp[] = { NULL };
    if (execve("/bin/true", argv, envp) == 0 || errno != EPERM) {
        return 32;
    }
    return 0;
}
#elif defined(__APPLE__)
static int child_macos_seatbelt_deny_net_and_proc(void) {
    if (isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NONE, NULL, 0U, NULL, 0U, 1) != ISURUS_SANDBOX_OK) {
        return 40;
    }
    errno = 0;
    char *argv[] = { (char *)"/usr/bin/true", NULL };
    char *envp[] = { NULL };
    if (execve("/usr/bin/true", argv, envp) == 0 || errno != EPERM) {
        return 41;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(80);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        errno = 0;
        int c_rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        int saved = errno;
        close(fd);
        if (c_rc == 0 || saved != EPERM) {
            return 42;
        }
    }
    return 0;
}
#endif

int main(void) {
    isurus_sandbox_caps_t caps = isurus_sandbox_probe();
    printf("OS Sandbox Probe: seccomp=%d landlock_abi=%d seatbelt=%d win32_job=%d\n",
           caps.seccomp_supported, caps.landlock_abi_version,
           caps.seatbelt_supported, caps.win32_job_supported);

    test_seatbelt_sbpl_builder();

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    if (caps.seccomp_supported) {
        check("seccomp_allow_none_blocks_net_and_proc", run_in_child(child_deny_net_and_proc) == 0);
        check("seccomp_allow_net_permits_socket_blocks_proc", run_in_child(child_allow_net_deny_proc) == 0);
        check("unified_apply_blocks_net_and_proc", run_in_child(child_unified_apply_deny_all) == 0);
    } else {
        check("seccomp_graceful_fallback", isurus_sandbox_apply_seccomp(ISURUS_SANDBOX_ALLOW_NONE, 0) == ISURUS_SANDBOX_OK);
    }
#elif defined(__APPLE__)
    check("macos_probe_seatbelt", caps.seatbelt_supported == 1);
    check("macos_seatbelt_blocks_net_and_proc", run_in_child(child_macos_seatbelt_deny_net_and_proc) == 0);
#elif defined(_WIN32)
    check("win32_probe_job", caps.win32_job_supported == 1);
    check("win32_unified_apply_strict_ok",
          isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NONE, NULL, 0U, NULL, 0U, 1) == ISURUS_SANDBOX_OK);
    {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        char cmd[] = "cmd.exe /c exit 0";
        memset(&si, 0, sizeof(si));
        si.cb = (DWORD)sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL created = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        if (created) {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        check("win32_job_blocks_child_process", created == FALSE);
    }
    {
        const char *ro[] = { "C:\\" };
        check("win32_paths_strict_unsupported",
              isurus_sandbox_apply_landlock(ro, 1U, NULL, 0U, 1) == ISURUS_SANDBOX_ERR_UNSUPPORTED);
    }
#else
    check("other_os_strict_unsupported", isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NONE, NULL, 0U, NULL, 0U, 1) == ISURUS_SANDBOX_ERR_UNSUPPORTED);
    check("other_os_advisory_ok", isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NONE, NULL, 0U, NULL, 0U, 0) == ISURUS_SANDBOX_OK);
#endif

    if (failures > 0) {
        fprintf(stderr, "OS SANDBOX TEST FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("ALL OS SANDBOX TESTS PASSED\n");
    return 0;
}
