/* Standalone C99 test for Wave R reactor mod and monotonic deadline helpers.
 * Drop-in for tests/test_reactor_mod.c
 *
 * Build & run (from repo root):
 *   gcc -std=c99 -Wall -Wextra -fsanitize=address,undefined -Iruntime \
 *       tests/test_reactor_mod.c -o /tmp/test_reactor_mod && /tmp/test_reactor_mod
 */
#include "isurus_rt.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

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

static void check_true(const char* name, int cond) {
    if (cond) {
        printf("[PASS] %s\n", name);
        g_pass++;
    } else {
        printf("[FAIL] %s\n", name);
        g_fail++;
    }
}

static void sleep_ms_exact(long ms) {
    struct timespec req;
    struct timespec rem;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
}

static void test_reactor_mod_linux_or_posix(void) {
    int64_t rx = isurus_reactor_new();
    check_true("reactor_new returns valid handle", rx >= 0);
    if (rx < 0) {
        return;
    }

    /* 1. Invalid rx / fd arguments must return -1. */
    check_eq_i64("reactor_mod invalid rx (-1, 0)",
                 isurus_reactor_mod(-1, 0, ISURUS_IO_READ), -1);
    check_eq_i64("reactor_mod invalid fd (rx, -1)",
                 isurus_reactor_mod(rx, -1, ISURUS_IO_READ), -1);
    check_eq_i64("reactor_mod invalid rx and fd (-1, -1)",
                 isurus_reactor_mod(-1, -1, ISURUS_IO_WRITE), -1);
    check_eq_i64("reactor_add invalid rx (-1, 0)",
                 isurus_reactor_add(-1, 0, ISURUS_IO_READ), -1);
    check_eq_i64("reactor_add invalid fd (rx, -1)",
                 isurus_reactor_add(rx, -1, ISURUS_IO_READ), -1);

    int pfd[2] = {-1, -1};
    int pr = pipe(pfd);
    check_eq_i64("pipe creation succeeds", pr, 0);
    if (pr != 0) {
        isurus_reactor_close(rx);
        return;
    }

    /* 2. mod on unregistered fd returns -1 (ENOENT on epoll). */
    errno = 0;
    int64_t mod_unreg = isurus_reactor_mod(rx, pfd[1], ISURUS_IO_WRITE);
    int mod_unreg_errno = errno;
    check_eq_i64("reactor_mod on unregistered fd returns -1", mod_unreg, -1);
#if defined(__linux__)
    check_eq_i64("reactor_mod on unregistered fd sets ENOENT", mod_unreg_errno, ENOENT);
#else
    (void)mod_unreg_errno;
#endif

    /* 3. Initial add succeeds; duplicate add fails (EEXIST on epoll); mod succeeds. */
    check_eq_i64("reactor_add pipe write-end with ISURUS_IO_READ",
                 isurus_reactor_add(rx, pfd[1], ISURUS_IO_READ), 0);

    errno = 0;
    int64_t dup_add = isurus_reactor_add(rx, pfd[1], ISURUS_IO_WRITE);
    int dup_add_errno = errno;
    check_eq_i64("duplicate reactor_add fails with -1", dup_add, -1);
#if defined(__linux__)
    check_eq_i64("duplicate reactor_add sets EEXIST", dup_add_errno, EEXIST);
#else
    (void)dup_add_errno;
#endif

    /* 4. Pipe write-end watching ISURUS_IO_READ should not fire as readable. */
    int64_t ev_fd = isurus_reactor_poll_events(rx, 20);
    check_eq_i64("poll with ISURUS_IO_READ on pipe write-end times out (0)", ev_fd, 0);

    /* Switch interest from ISURUS_IO_READ -> ISURUS_IO_WRITE. */
    check_eq_i64("reactor_mod switches interest to ISURUS_IO_WRITE",
                 isurus_reactor_mod(rx, pfd[1], ISURUS_IO_WRITE), 0);

    ev_fd = isurus_reactor_poll_events(rx, 200);
    int64_t mask = isurus_reactor_last_events();
    check_eq_i64("poll after mod to ISURUS_IO_WRITE returns write-end fd", ev_fd, (int64_t)pfd[1]);
    check_true("last_events includes ISURUS_IO_WRITE", (mask & ISURUS_IO_WRITE) != 0);
    check_true("last_events excludes ISURUS_IO_READ", (mask & ISURUS_IO_READ) == 0);

    /* Switch back to ISURUS_IO_READ to confirm ISURUS_IO_WRITE was replaced. */
    check_eq_i64("reactor_mod switches interest back to ISURUS_IO_READ",
                 isurus_reactor_mod(rx, pfd[1], ISURUS_IO_READ), 0);
    ev_fd = isurus_reactor_poll_events(rx, 20);
    check_eq_i64("poll after mod back to ISURUS_IO_READ times out (0)", ev_fd, 0);

    /* Delete fd and confirm mod fails again. */
    check_eq_i64("reactor_del removes pipe write-end", isurus_reactor_del(rx, pfd[1]), 0);
    errno = 0;
    int64_t mod_after_del = isurus_reactor_mod(rx, pfd[1], ISURUS_IO_WRITE);
    int mod_after_del_errno = errno;
    check_eq_i64("reactor_mod after del returns -1", mod_after_del, -1);
#if defined(__linux__)
    check_eq_i64("reactor_mod after del sets ENOENT", mod_after_del_errno, ENOENT);
#else
    (void)mod_after_del_errno;
#endif

    close(pfd[0]);
    close(pfd[1]);
    isurus_reactor_close(rx);
}

static void test_mono_ms_and_deadline(void) {
    int64_t t0 = isurus_mono_ms();
    check_true("isurus_mono_ms returns positive value", t0 > 0);

    sleep_ms_exact(25);
    int64_t t1 = isurus_mono_ms();
    check_true("isurus_mono_ms is monotonic (t1 >= t0)", t1 >= t0);
    check_true("isurus_mono_ms advances across 25ms sleep (delta >= 15ms)", (t1 - t0) >= 15);

    /* Deadline edge cases: <= 0 means no deadline (never expired). */
    check_eq_i64("isurus_deadline_expired(0) == 0", isurus_deadline_expired(0), 0);
    check_eq_i64("isurus_deadline_expired(-1) == 0", isurus_deadline_expired(-1), 0);
    check_eq_i64("isurus_deadline_expired(INT64_MIN) == 0", isurus_deadline_expired(INT64_MIN), 0);

    /* Past, immediate, and future deadlines. */
    int64_t now = isurus_mono_ms();
    check_eq_i64("isurus_deadline_expired(now - 1) == 1", isurus_deadline_expired(now - 1), 1);
    check_eq_i64("isurus_deadline_expired(now) == 1", isurus_deadline_expired(now), 1);
    check_eq_i64("isurus_deadline_expired(now + 60000) == 0",
                 isurus_deadline_expired(now + 60000), 0);
}

int main(void) {
    test_reactor_mod_linux_or_posix();
    test_mono_ms_and_deadline();

    printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
