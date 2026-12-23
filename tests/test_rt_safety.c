#include "isurus_rt.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_eq_i64(const char* name, int64_t got, int64_t expected) {
    if (got == expected) {
        printf("[PASS] %s (got=%lld)\n", name, (long long)got);
        g_pass++;
    } else {
        printf("[FAIL] %s (got=%lld, expected=%lld)\n", name, (long long)got, (long long)expected);
        g_fail++;
    }
}

static void check_trap_exit(const char* name, void (*fn)(void), int expected_exit) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        printf("[FAIL] %s (fork failed)\n", name);
        g_fail++;
        return;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        fn();
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        printf("[FAIL] %s (waitpid failed)\n", name);
        g_fail++;
        return;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == expected_exit) {
        printf("[PASS] %s (exit=%d)\n", name, WEXITSTATUS(status));
        g_pass++;
    } else if (WIFEXITED(status)) {
        printf("[FAIL] %s (exit=%d, expected=%d)\n", name, WEXITSTATUS(status), expected_exit);
        g_fail++;
    } else if (WIFSIGNALED(status)) {
        printf("[FAIL] %s (killed by signal %d, expected exit=%d)\n", name, WTERMSIG(status), expected_exit);
        g_fail++;
    } else {
        printf("[FAIL] %s (unexpected wait status=%d)\n", name, status);
        g_fail++;
    }
}

/* Overflow / arithmetic trap tests (expected exit 106) */
static void trap_add_overflow(void) {
    volatile int64_t a = INT64_MAX;
    volatile int64_t b = 1;
    volatile int64_t r = isurus_i64_add(a, b);
    (void)r;
}

static void trap_sub_underflow(void) {
    volatile int64_t a = INT64_MIN;
    volatile int64_t b = 1;
    volatile int64_t r = isurus_i64_sub(a, b);
    (void)r;
}

static void trap_mul_overflow(void) {
    volatile int64_t a = INT64_MIN;
    volatile int64_t b = -1;
    volatile int64_t r = isurus_i64_mul(a, b);
    (void)r;
}

static void trap_div_overflow(void) {
    volatile int64_t a = INT64_MIN;
    volatile int64_t b = -1;
    volatile int64_t r = isurus_i64_div(a, b);
    (void)r;
}

static void trap_mod_overflow(void) {
    volatile int64_t a = INT64_MIN;
    volatile int64_t b = -1;
    volatile int64_t r = isurus_i64_mod(a, b);
    (void)r;
}

static void trap_div_zero(void) {
    volatile int64_t a = 1;
    volatile int64_t b = 0;
    volatile int64_t r = isurus_i64_div(a, b);
    (void)r;
}

static void trap_mod_zero(void) {
    volatile int64_t a = 1;
    volatile int64_t b = 0;
    volatile int64_t r = isurus_i64_mod(a, b);
    (void)r;
}

static void trap_neg_min(void) {
    volatile int64_t a = INT64_MIN;
    volatile int64_t r = isurus_i64_neg(a);
    (void)r;
}

/* Bounds trap tests (expected exit 102) */
static void trap_shift_left_oob(void) {
    volatile int64_t a = 1;
    volatile int64_t n = 64;
    volatile int64_t r = isurus_i64_shl(a, n);
    (void)r;
}

static void trap_shift_right_neg(void) {
    volatile int64_t a = 1;
    volatile int64_t n = -1;
    volatile int64_t r = isurus_i64_shr(a, n);
    (void)r;
}

static void trap_bytes_at_oob(void) {
    const uint8_t buf[4] = {10, 20, 30, 40};
    volatile int64_t idx = 4;
    volatile uint8_t v = isurus_bytes_at(buf, 4, idx);
    (void)v;
}

static void trap_bytes_set_neg(void) {
    uint8_t buf[4] = {10, 20, 30, 40};
    volatile int64_t idx = -1;
    isurus_bytes_set(buf, 4, idx, 99);
}

static void trap_bounds_fail_direct(void) {
    isurus_bounds_fail(5, 3);
}

int main(void) {
    printf("=== isurus_rt.h Safety & Overflow Trap Verification ===\n");

    /* 1. Arithmetic overflow & division-by-zero traps (exit 106) */
    check_trap_exit("i64_add(INT64_MAX, 1)", trap_add_overflow, 106);
    check_trap_exit("i64_sub(INT64_MIN, 1)", trap_sub_underflow, 106);
    check_trap_exit("i64_mul(INT64_MIN, -1)", trap_mul_overflow, 106);
    check_trap_exit("i64_div(INT64_MIN, -1)", trap_div_overflow, 106);
    check_trap_exit("i64_mod(INT64_MIN, -1)", trap_mod_overflow, 106);
    check_trap_exit("i64_div(1, 0)", trap_div_zero, 106);
    check_trap_exit("i64_mod(1, 0)", trap_mod_zero, 106);
    check_trap_exit("i64_neg(INT64_MIN)", trap_neg_min, 106);

    /* 2. Bounds traps (exit 102) */
    check_trap_exit("i64_shl(1, 64)", trap_shift_left_oob, 102);
    check_trap_exit("i64_shr(1, -1)", trap_shift_right_neg, 102);
    check_trap_exit("bytes_at(len=4, idx=4)", trap_bytes_at_oob, 102);
    check_trap_exit("bytes_set(len=4, idx=-1)", trap_bytes_set_neg, 102);
    check_trap_exit("bounds_fail(5, 3)", trap_bounds_fail_direct, 102);

    /* 3. Normal boundary ops & isurus_str_len */
    volatile int64_t vmax = INT64_MAX;
    volatile int64_t vmin = INT64_MIN;
    volatile int64_t zero = 0;
    volatile int64_t one = 1;
    check_eq_i64("i64_add(INT64_MAX, 0)", isurus_i64_add(vmax, zero), INT64_MAX);
    check_eq_i64("i64_add(INT64_MIN, 1)", isurus_i64_add(vmin, one), INT64_MIN + 1);
    check_eq_i64("i64_sub(INT64_MAX, 1)", isurus_i64_sub(vmax, one), INT64_MAX - 1);
    check_eq_i64("i64_mul(INT64_MAX, 1)", isurus_i64_mul(vmax, one), INT64_MAX);
    check_eq_i64("i64_div(INT64_MIN, 1)", isurus_i64_div(vmin, one), INT64_MIN);
    check_eq_i64("i64_mod(INT64_MIN, 1)", isurus_i64_mod(vmin, one), 0);
    check_eq_i64("i64_neg(INT64_MAX)", isurus_i64_neg(vmax), -INT64_MAX);

    check_eq_i64("str_len(\"\")", isurus_str_len(""), 0);
    check_eq_i64("str_len(\"hello\")", isurus_str_len("hello"), 5);
    check_eq_i64("str_len(NULL)", isurus_str_len(NULL), 0);

    printf("SUMMARY: %d passed, %d failed, %d total\n", g_pass, g_fail, g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
