#ifndef UR_RT_H
#define UR_RT_H

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif
typedef SOCKET ur_sock_t;
typedef int ur_io_len_t;
#define UR_INVALID_SOCK INVALID_SOCKET
#define ur_close_sock(s) closesocket(s)
static inline void ur_net_init(void) {
    static bool ur_wsa_inited = false;
    if (!ur_wsa_inited) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            ur_wsa_inited = true;
        }
    }
}
#else
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
typedef int ur_sock_t;
typedef size_t ur_io_len_t;
#define UR_INVALID_SOCK (-1)
#define ur_close_sock(s) close(s)
static inline void ur_net_init(void) {}
#endif

typedef const char* ur_str;

/* Global Perceus RC telemetry (useful for leak & reuse verification) */
static int64_t ur_rc_live_allocs = 0;
static int64_t ur_rc_in_place_reuses = 0;

static inline int64_t ur_str_len(ur_str s) {
    return s ? (int64_t)strlen(s) : 0;
}

static inline void ur_print(ur_str s) {
    printf("%s\n", s ? s : "");
    fflush(stdout);
}

static inline void ur_print_i64(int64_t n) {
    printf("%lld\n", (long long)n);
    fflush(stdout);
}

static inline void ur_print_bool(bool b) {
    printf("%s\n", b ? "true" : "false");
    fflush(stdout);
}

static inline void ur_print_f64(double x) {
    printf("%.15g\n", x);
    fflush(stdout);
}

static inline void ur_print_u8(uint8_t n) {
    printf("%u\n", (unsigned)n);
    fflush(stdout);
}

static inline void ur_print_u32(uint32_t n) {
    printf("%lu\n", (unsigned long)n);
    fflush(stdout);
}

static inline void ur_print_u64(uint64_t n) {
    printf("%llu\n", (unsigned long long)n);
    fflush(stdout);
}

static inline double ur_i64_to_f64(int64_t n) {
    return (double)n;
}

static inline int64_t ur_u8_to_i64(uint8_t n) {
    return (int64_t)n;
}

static inline int64_t ur_u32_to_i64(uint32_t n) {
    return (int64_t)n;
}

static inline int64_t ur_u64_to_i64(uint64_t n) {
    if (n <= (uint64_t)INT64_MAX) return (int64_t)n;
    return -1 - (int64_t)(UINT64_MAX - n);
}

static inline uint64_t ur_i64_to_u64(int64_t n) {
    return (uint64_t)n;
}

static inline int64_t ur_f64_to_i64(double x) {
    return (int64_t)x;
}

static inline double ur_f64_abs(double x) {
    return x < 0.0 ? -x : x;
}

/* Checked i64 arithmetic: overflow or division by zero traps with exit code 106. */
/* === Call-stack trace for runtime traps (zero-oracle no-op under UR_HARDENED) === */
#if defined(UR_HARDENED)
static inline void ur_frame_push(const char* fn_name, const char* file, int line) {
    (void)fn_name; (void)file; (void)line;
}
static inline void ur_frame_pop(void) {}
static inline void ur_print_stacktrace(void) {}
#else
#define UR_MAX_FRAMES 64
typedef struct {
    const char* fn;
    const char* file;
    int line;
} ur_frame_t;
#if defined(_MSC_VER)
static __declspec(thread) ur_frame_t ur_frames[UR_MAX_FRAMES];
static __declspec(thread) int ur_frame_top = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local ur_frame_t ur_frames[UR_MAX_FRAMES];
static _Thread_local int ur_frame_top = 0;
#else
static __thread ur_frame_t ur_frames[UR_MAX_FRAMES];
static __thread int ur_frame_top = 0;
#endif
static inline void ur_frame_push(const char* fn_name, const char* file, int line) {
    if (ur_frame_top < UR_MAX_FRAMES) {
        ur_frames[ur_frame_top].fn = fn_name;
        ur_frames[ur_frame_top].file = file;
        ur_frames[ur_frame_top].line = line;
    }
    ur_frame_top++;
}
static inline void ur_frame_pop(void) {
    if (ur_frame_top > 0) ur_frame_top--;
}
static inline void ur_print_stacktrace(void) {
    int n = ur_frame_top < UR_MAX_FRAMES ? ur_frame_top : UR_MAX_FRAMES;
    if (n <= 0) return;
    fprintf(stderr, "Stack trace:\n");
    for (int i = n - 1; i >= 0; i--) {
        fprintf(stderr, "  at %s (%s:%d)\n", ur_frames[i].fn, ur_frames[i].file, ur_frames[i].line);
    }
}
#endif

static inline void ur_arith_fail(const char* op) {
    fprintf(stderr, "UR ARITHMETIC FAILURE: i64 overflow or division by zero in '%s'\n", op);
    ur_print_stacktrace();
    exit(106);
}

static inline int64_t ur_i64_add(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (__builtin_add_overflow(a, b, &r)) ur_arith_fail("+");
    return r;
#else
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) ur_arith_fail("+");
    return a + b;
#endif
}

static inline int64_t ur_i64_sub(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (__builtin_sub_overflow(a, b, &r)) ur_arith_fail("-");
    return r;
#else
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) ur_arith_fail("-");
    return a - b;
#endif
}

static inline int64_t ur_i64_mul(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (__builtin_mul_overflow(a, b, &r)) ur_arith_fail("*");
    return r;
#else
    if (a != 0) {
        if (a > 0) {
            if (b > 0) {
                if (a > INT64_MAX / b) ur_arith_fail("*");
            } else {
                if (b < INT64_MIN / a) ur_arith_fail("*");
            }
        } else {
            if (b > 0) {
                if (a < INT64_MIN / b) ur_arith_fail("*");
            } else {
                if (b < INT64_MAX / a) ur_arith_fail("*");
            }
        }
    }
    return a * b;
#endif
}

static inline int64_t ur_i64_div(int64_t a, int64_t b) {
    if (b == 0) ur_arith_fail("/");
    if (a == INT64_MIN && b == -1) ur_arith_fail("/");
    return a / b;
}

static inline int64_t ur_i64_mod(int64_t a, int64_t b) {
    if (b == 0) ur_arith_fail("%");
    if (a == INT64_MIN && b == -1) ur_arith_fail("%");
    return a % b;
}

static inline int64_t ur_i64_neg(int64_t a) {
    if (a == INT64_MIN) ur_arith_fail("-");
    return -a;
}

/* Explicit two's-complement wrapping arithmetic (never traps). */
static inline int64_t ur_i64_wrapping_add(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a + (uint64_t)b);
}

static inline int64_t ur_i64_wrapping_sub(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a - (uint64_t)b);
}

static inline int64_t ur_i64_wrapping_mul(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a * (uint64_t)b);
}

static inline int64_t ur_i64_wrapping_neg(int64_t a) {
    return (int64_t)(0ULL - (uint64_t)a);
}

static inline void ur_arith_fail_ty(const char* ty, const char* op) {
    fprintf(stderr, "UR ARITHMETIC FAILURE: %s overflow or division by zero in '%s'\n", ty, op);
    exit(106);
}

static inline void ur_shift_fail(int64_t n, int width) {
    fprintf(stderr, "UR BOUNDS FAILURE: shift/rotate amount %lld out of range 0..%d\n",
            (long long)n, width - 1);
    exit(102);
}

/* Checked unsigned arithmetic (traps with exit code 106). */
static inline uint8_t ur_u8_add(uint8_t a, uint8_t b) {
    unsigned r = (unsigned)a + (unsigned)b;
    if (r > 255U) ur_arith_fail_ty("u8", "+");
    return (uint8_t)r;
}

static inline uint8_t ur_u8_sub(uint8_t a, uint8_t b) {
    if ((unsigned)a < (unsigned)b) ur_arith_fail_ty("u8", "-");
    return (uint8_t)((unsigned)a - (unsigned)b);
}

static inline uint8_t ur_u8_mul(uint8_t a, uint8_t b) {
    unsigned r = (unsigned)a * (unsigned)b;
    if (r > 255U) ur_arith_fail_ty("u8", "*");
    return (uint8_t)r;
}

static inline uint8_t ur_u8_div(uint8_t a, uint8_t b) {
    if (b == 0) ur_arith_fail_ty("u8", "/");
    return (uint8_t)(a / b);
}

static inline uint8_t ur_u8_mod(uint8_t a, uint8_t b) {
    if (b == 0) ur_arith_fail_ty("u8", "%");
    return (uint8_t)(a % b);
}

static inline uint32_t ur_u32_add(uint32_t a, uint32_t b) {
    uint64_t r = (uint64_t)a + (uint64_t)b;
    if (r > UINT32_MAX) ur_arith_fail_ty("u32", "+");
    return (uint32_t)r;
}

static inline uint32_t ur_u32_sub(uint32_t a, uint32_t b) {
    if (a < b) ur_arith_fail_ty("u32", "-");
    return a - b;
}

static inline uint32_t ur_u32_mul(uint32_t a, uint32_t b) {
    uint64_t r = (uint64_t)a * (uint64_t)b;
    if (r > UINT32_MAX) ur_arith_fail_ty("u32", "*");
    return (uint32_t)r;
}

static inline uint32_t ur_u32_div(uint32_t a, uint32_t b) {
    if (b == 0) ur_arith_fail_ty("u32", "/");
    return a / b;
}

static inline uint32_t ur_u32_mod(uint32_t a, uint32_t b) {
    if (b == 0) ur_arith_fail_ty("u32", "%");
    return a % b;
}

static inline uint64_t ur_u64_add(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) ur_arith_fail_ty("u64", "+");
    return a + b;
}

static inline uint64_t ur_u64_sub(uint64_t a, uint64_t b) {
    if (a < b) ur_arith_fail_ty("u64", "-");
    return a - b;
}

static inline uint64_t ur_u64_mul(uint64_t a, uint64_t b) {
    if (a != 0 && b > UINT64_MAX / a) ur_arith_fail_ty("u64", "*");
    return a * b;
}

static inline uint64_t ur_u64_div(uint64_t a, uint64_t b) {
    if (b == 0) ur_arith_fail_ty("u64", "/");
    return a / b;
}

static inline uint64_t ur_u64_mod(uint64_t a, uint64_t b) {
    if (b == 0) ur_arith_fail_ty("u64", "%");
    return a % b;
}

/* Checked shifts and rotations (out-of-range amount traps with exit code 102). */
static inline int64_t ur_i64_shl(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    return ur_u64_to_i64((uint64_t)a << (unsigned)n);
}

static inline int64_t ur_i64_shr(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    if (a < 0) return ur_u64_to_i64(~((~(uint64_t)a) >> (unsigned)n));
    return (int64_t)((uint64_t)a >> (unsigned)n);
}

static inline uint8_t ur_u8_shl(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) ur_shift_fail(n, 8);
    return (uint8_t)((unsigned)a << (unsigned)n);
}

static inline uint8_t ur_u8_shr(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) ur_shift_fail(n, 8);
    return (uint8_t)((unsigned)a >> (unsigned)n);
}

static inline uint32_t ur_u32_shl(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) ur_shift_fail(n, 32);
    return (uint32_t)((uint64_t)a << (unsigned)n);
}

static inline uint32_t ur_u32_shr(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) ur_shift_fail(n, 32);
    return a >> (unsigned)n;
}

static inline uint64_t ur_u64_shl(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    return a << (unsigned)n;
}

static inline uint64_t ur_u64_shr(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    return a >> (unsigned)n;
}

static inline int64_t ur_i64_rotl(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    uint64_t v = (uint64_t)a;
    if (s == 0) return a;
    return ur_u64_to_i64((v << s) | (v >> (64U - s)));
}

static inline int64_t ur_i64_rotr(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    uint64_t v = (uint64_t)a;
    if (s == 0) return a;
    return ur_u64_to_i64((v >> s) | (v << (64U - s)));
}

static inline uint8_t ur_u8_rotl(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) ur_shift_fail(n, 8);
    unsigned s = (unsigned)n;
    unsigned v = (unsigned)a;
    if (s == 0) return a;
    return (uint8_t)(((v << s) | (v >> (8U - s))) & 0xFFU);
}

static inline uint8_t ur_u8_rotr(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) ur_shift_fail(n, 8);
    unsigned s = (unsigned)n;
    unsigned v = (unsigned)a;
    if (s == 0) return a;
    return (uint8_t)(((v >> s) | (v << (8U - s))) & 0xFFU);
}

static inline uint32_t ur_u32_rotl(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) ur_shift_fail(n, 32);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (uint32_t)((a << s) | (a >> (32U - s)));
}

static inline uint32_t ur_u32_rotr(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) ur_shift_fail(n, 32);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (uint32_t)((a >> s) | (a << (32U - s)));
}

static inline uint64_t ur_u64_rotl(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (a << s) | (a >> (64U - s));
}

static inline uint64_t ur_u64_rotr(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) ur_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (a >> s) | (a << (64U - s));
}

static inline int64_t ur_rc_live(void) {
    return ur_rc_live_allocs;
}

static inline int64_t ur_rc_reuses(void) {
    return ur_rc_in_place_reuses;
}

static inline int64_t ur_clock_now_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uint64_t ticks = (uint64_t)uli.QuadPart;
    if (ticks < 116444736000000000ULL) return 0;
    return (int64_t)((ticks - 116444736000000000ULL) / 10000ULL);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
#endif
}

static inline void ur_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
#ifdef UR_HARDENED
    (void)kind; (void)fn_name; (void)expr; (void)line;
    fprintf(stderr, "UR CONTRACT FAILURE\n");
#else
    fprintf(stderr, "UR CONTRACT FAILURE [%s] in %s (line %d): %s\n", kind, fn_name, line, expr);
    ur_print_stacktrace();
#endif
    exit(101);
}

static void (*ur_assert_fail_hook)(const char*) = NULL;

static inline void ur_assert_fail(const char* msg) {
    if (ur_assert_fail_hook) {
        ur_assert_fail_hook(msg);
        return;
    }
    fprintf(stderr, "UR ASSERTION FAILURE: %s\n", msg ? msg : "assertion failed");
    exit(105);
}

static inline void ur_assert(bool cond) {
    if (!cond) ur_assert_fail("assert(false) failed");
}

static inline void ur_assert_eq(int64_t a, int64_t b) {
    if (a != b) {
        char buf[128];
        snprintf(buf, sizeof(buf), "assert_eq failed: %lld != %lld", (long long)a, (long long)b);
        ur_assert_fail(buf);
    }
}

static inline void ur_assert_str_eq(ur_str a, ur_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    if (strcmp(sa, sb) != 0) {
        char buf[256];
        snprintf(buf, sizeof(buf), "assert_str_eq failed: '%s' != '%s'", sa, sb);
        ur_assert_fail(buf);
    }
}

static inline void ur_oom(void);

/* String & JSON stdlib helpers */
static inline ur_str ur_str_concat(ur_str a, ur_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    size_t la = strlen(sa);
    size_t lb = strlen(sb);
    char* out = (char*)malloc(la + lb + 1);
    if (!out) ur_oom();
    memcpy(out, sa, la);
    memcpy(out + la, sb, lb + 1);
    return out;
}

static inline bool ur_str_contains(ur_str hay, ur_str needle) {
    if (!hay || !needle) return false;
    return strstr(hay, needle) != NULL;
}

static inline ur_str ur_str_trim(ur_str s) {
    if (!s) return "";
    const char* start = s;
    while (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r') start++;
    const char* end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\n' || end[-1] == '\r')) end--;
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) ur_oom();
    memcpy(out, start, n);
    out[n] = '\0';
    return out;
}

static inline bool ur_str_eq(ur_str a, ur_str b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

static inline bool ur_str_starts_with(ur_str s, ur_str prefix) {
    if (!s || !prefix) return false;
    size_t plen = strlen(prefix);
    return strncmp(s, prefix, plen) == 0;
}

static inline ur_str ur_str_slice(ur_str s, int64_t start, int64_t end) {
    if (!s) return "";
    int64_t slen = (int64_t)strlen(s);
    if (start < 0) start = 0;
    if (end > slen) end = slen;
    if (start >= end) return "";
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) ur_oom();
    memcpy(out, s + start, n);
    out[n] = '\0';
    return out;
}

static int ur_g_argc = 0;
static char** ur_g_argv = NULL;

static inline void ur_init_args(int argc, char** argv) {
    ur_g_argc = argc;
    ur_g_argv = argv;
}

static inline int64_t ur_args_len(void) {
    return (int64_t)ur_g_argc;
}

static inline ur_str ur_str_replace(ur_str s, ur_str from, ur_str to) {
    const char* src = s ? s : "";
    const char* needle = from ? from : "";
    const char* repl = to ? to : "";
    size_t nlen = strlen(needle);
    if (nlen == 0) {
        size_t slen = strlen(src);
        char* copy = (char*)malloc(slen + 1);
        if (!copy) ur_oom();
        memcpy(copy, src, slen + 1);
        return copy;
    }
    size_t rlen = strlen(repl);
    size_t count = 0;
    const char* scan = src;
    while ((scan = strstr(scan, needle)) != NULL) {
        count++;
        scan += nlen;
    }
    size_t slen = strlen(src);
    size_t out_len = slen + count * (rlen >= nlen ? (rlen - nlen) : 0);
    if (rlen < nlen) out_len = slen - count * (nlen - rlen);
    char* out = (char*)malloc(out_len + 1);
    if (!out) ur_oom();
    char* dst = out;
    scan = src;
    const char* hit = NULL;
    while ((hit = strstr(scan, needle)) != NULL) {
        size_t chunk = (size_t)(hit - scan);
        memcpy(dst, scan, chunk);
        dst += chunk;
        memcpy(dst, repl, rlen);
        dst += rlen;
        scan = hit + nlen;
    }
    size_t tail = strlen(scan);
    memcpy(dst, scan, tail + 1);
    return out;
}

static inline ur_str ur_path_join(ur_str a, ur_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    size_t la = strlen(sa);
    size_t lb = strlen(sb);
    while (la > 0 && (sa[la - 1] == '/' || sa[la - 1] == '\\')) la--;
    while (*sb == '/' || *sb == '\\') { sb++; lb--; }
    if (la == 0) {
        char* out = (char*)malloc(lb + 1);
        if (!out) ur_oom();
        memcpy(out, sb, lb + 1);
        return out;
    }
    if (lb == 0) {
        char* out = (char*)malloc(la + 1);
        if (!out) ur_oom();
        memcpy(out, sa, la);
        out[la] = '\0';
        return out;
    }
    char sep = '/';
#ifdef _WIN32
    if (strchr(sa, '\\') != NULL) sep = '\\';
#endif
    char* out = (char*)malloc(la + 1 + lb + 1);
    if (!out) ur_oom();
    memcpy(out, sa, la);
    out[la] = sep;
    memcpy(out + la + 1, sb, lb + 1);
    return out;
}

static inline char* ur_raw_stdin_read_line(void) {
    size_t cap = 256;
    size_t len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) ur_oom();
    int ch;
    while ((ch = fgetc(stdin)) != EOF) {
        if (ch == '\n') break;
        if (len + 2 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); ur_oom(); }
            buf = nb;
        }
        buf[len++] = (char)ch;
    }
    if (ch == EOF && len == 0) {
        free(buf);
        return NULL;
    }
    while (len > 0 && buf[len - 1] == '\r') len--;
    buf[len] = '\0';
    return buf;
}

static inline ur_str ur_raw_args_get(int64_t idx) {
    if (idx < 0 || idx >= (int64_t)ur_g_argc || !ur_g_argv) return NULL;
    return ur_g_argv[idx];
}

static inline ur_str ur_i64_to_str(int64_t n) {
    char* buf = (char*)malloc(32);
    if (!buf) ur_oom();
    snprintf(buf, 32, "%lld", (long long)n);
    return buf;
}

static inline ur_str ur_f64_to_str(double x) {
    char* buf = (char*)malloc(48);
    if (!buf) ur_oom();
    snprintf(buf, 48, "%.15g", x);
    return buf;
}

static inline ur_str ur_raw_json_get(ur_str json, ur_str key) {
    if (!json || !key) return NULL;
    size_t klen = strlen(key);
    char* pat = (char*)malloc(klen + 3);
    if (!pat) ur_oom();
    pat[0] = '"';
    memcpy(pat + 1, key, klen);
    pat[klen + 1] = '"';
    pat[klen + 2] = '\0';
    const char* p = json;
    while ((p = strstr(p, pat)) != NULL) {
        p += klen + 2;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p != ':') continue;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        free(pat);
        if (*p == '"') {
            p++;
            const char* start = p;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) p += 2;
                else p++;
            }
            size_t len = (size_t)(p - start);
            char* out = (char*)malloc(len + 1);
            if (!out) ur_oom();
            memcpy(out, start, len);
            out[len] = '\0';
            return out;
        } else {
            const char* start = p;
            while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\n' && *p != '\r' && *p != '\t') p++;
            size_t len = (size_t)(p - start);
            if (len == 0) return NULL;
            char* out = (char*)malloc(len + 1);
            if (!out) ur_oom();
            memcpy(out, start, len);
            out[len] = '\0';
            return out;
        }
    }
    free(pat);
    return NULL;
}

/* Net.Listen stdlib helper: accept one HTTP request on 127.0.0.1:port and respond 200 OK */
static inline char* ur_raw_http_serve_once(int64_t port, ur_str body) {
    if (port <= 0 || port > 65535) return NULL;
    ur_net_init();
    ur_sock_t sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == UR_INVALID_SOCK) return NULL;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        ur_close_sock(sfd);
        return NULL;
    }
    if (listen(sfd, 4) != 0) {
        ur_close_sock(sfd);
        return NULL;
    }
    ur_sock_t cfd = accept(sfd, NULL, NULL);
    ur_close_sock(sfd);
    if (cfd == UR_INVALID_SOCK) return NULL;
    char req[1024];
    long rn = (long)recv(cfd, req, (ur_io_len_t)(sizeof(req) - 1), 0);
    if (rn <= 0) {
        ur_close_sock(cfd);
        return NULL;
    }
    req[rn] = '\0';
    char* sp1 = strchr(req, ' ');
    char* path_out = NULL;
    if (sp1) {
        char* pstart = sp1 + 1;
        char* sp2 = strchr(pstart, ' ');
        size_t plen = sp2 ? (size_t)(sp2 - pstart) : strlen(pstart);
        path_out = (char*)malloc(plen + 1);
        if (!path_out) { ur_close_sock(cfd); ur_oom(); }
        memcpy(path_out, pstart, plen);
        path_out[plen] = '\0';
    } else {
        path_out = (char*)malloc(2);
        if (!path_out) { ur_close_sock(cfd); ur_oom(); }
        strcpy(path_out, "/");
    }
    const char* b = body ? body : "";
    size_t blen = strlen(b);
    size_t rcap = blen + 160;
    char* resp = (char*)malloc(rcap);
    if (!resp) { free(path_out); ur_close_sock(cfd); ur_oom(); }
    int n = snprintf(resp, rcap,
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        blen, b);
    if (n > 0) {
        size_t sent = 0;
        while (sent < (size_t)n) {
            long w = (long)send(cfd, resp + sent, (ur_io_len_t)((size_t)n - sent), 0);
            if (w <= 0) break;
            sent += (size_t)w;
        }
    }
    free(resp);
    ur_close_sock(cfd);
    return path_out;
}

static inline int64_t ur_raw_http_serve_n(int64_t port, int64_t max_reqs, ur_str body) {
    if (port <= 0 || port > 65535 || max_reqs <= 0) return -1;
    ur_net_init();
    ur_sock_t sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == UR_INVALID_SOCK) return -1;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        ur_close_sock(sfd);
        return -1;
    }
    if (listen(sfd, 16) != 0) {
        ur_close_sock(sfd);
        return -1;
    }
    const char* b = body ? body : "";
    size_t blen = strlen(b);
    size_t rcap = blen + 160;
    char* resp = (char*)malloc(rcap);
    if (!resp) { ur_close_sock(sfd); ur_oom(); }
    int rlen = snprintf(resp, rcap,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        blen, b);
    int64_t served = 0;
    while (served < max_reqs) {
        ur_sock_t cfd = accept(sfd, NULL, NULL);
        if (cfd == UR_INVALID_SOCK) break;
        char req[1024];
        long rn = (long)recv(cfd, req, (ur_io_len_t)(sizeof(req) - 1), 0);
        if (rn > 0 && rlen > 0) {
            size_t sent = 0;
            while (sent < (size_t)rlen) {
                long w = (long)send(cfd, resp + sent, (ur_io_len_t)((size_t)rlen - sent), 0);
                if (w <= 0) break;
                sent += (size_t)w;
            }
            served++;
        }
        ur_close_sock(cfd);
    }
    free(resp);
    ur_close_sock(sfd);
    return served;
}

static inline void ur_bounds_fail(int64_t idx, int64_t len) {
    fprintf(stderr, "UR BOUNDS FAILURE: index %lld out of bounds for vec of len %lld\n",
            (long long)idx, (long long)len);
    ur_print_stacktrace();
    exit(102);
}

static inline void ur_bytes_bounds_fail(int64_t idx, int64_t len) {
    fprintf(stderr, "UR BOUNDS FAILURE: index %lld out of bounds for bytes[%lld]\n",
            (long long)idx, (long long)len);
    exit(102);
}

static inline uint8_t ur_bytes_at(const uint8_t* data, int64_t len, int64_t idx) {
    if (idx < 0 || idx >= len) ur_bytes_bounds_fail(idx, len);
    return data[idx];
}

static inline void ur_bytes_set(uint8_t* data, int64_t len, int64_t idx, uint8_t v) {
    if (idx < 0 || idx >= len) ur_bytes_bounds_fail(idx, len);
    data[idx] = v;
}

static inline bool ur_bytes_eq(const uint8_t* a, const uint8_t* b, int64_t len) {
    volatile uint8_t diff = 0;
    for (int64_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0;
}

/* Secret hygiene: constant-time memory equality and zeroize-on-drop */
static inline bool ur_ct_eq_mem(const void* a, const void* b, size_t len) {
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(pa[i] ^ pb[i]));
    }
    return diff == 0;
}

static inline bool ur_ct_eq_str(ur_str a, ur_str b) {
    const uint8_t* sa = (const uint8_t*)(a ? a : "");
    const uint8_t* sb = (const uint8_t*)(b ? b : "");
    size_t la = strlen((const char*)sa);
    size_t lb = strlen((const char*)sb);
    size_t max_len = la > lb ? la : lb;
    volatile size_t diff = la ^ lb;
    for (size_t i = 0; i < max_len; i++) {
        uint8_t ba = i < la ? sa[i] : 0;
        uint8_t bb = i < lb ? sb[i] : 0;
        diff = diff | (size_t)(ba ^ bb);
    }
    return diff == 0;
}

static inline void ur_zeroize(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#ifdef _WIN32
    SecureZeroMemory(ptr, len);
#else
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len--) {
        *p++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
#endif
}

/* OS CSPRNG helper (Crypto.Rng capability; never uses predictable rand()) */
static inline void ur_csprng_fail(const char* msg) {
    fprintf(stderr, "UR CSPRNG FAILURE: %s\n", msg ? msg : "entropy source unavailable");
    exit(107);
}

static inline void ur_csprng_fill(uint8_t* buf, size_t len) {
    if (!buf || len == 0) return;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        ur_csprng_fail("BCryptGenRandom failed");
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(buf, len);
#elif defined(__linux__)
    size_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
        } else {
            break;
        }
    }
    if (off < len) {
        FILE* fp = fopen("/dev/urandom", "rb");
        if (!fp) ur_csprng_fail("failed to open /dev/urandom");
        size_t got = fread(buf + off, 1, len - off, fp);
        fclose(fp);
        if (got != len - off) ur_csprng_fail("short read from /dev/urandom");
    }
#else
    FILE* fp = fopen("/dev/urandom", "rb");
    if (!fp) ur_csprng_fail("failed to open /dev/urandom");
    size_t got = fread(buf, 1, len, fp);
    fclose(fp);
    if (got != len) ur_csprng_fail("short read from /dev/urandom");
#endif
}

static inline uint64_t ur_raw_csprng_u64(void) {
    uint64_t v = 0;
    ur_csprng_fill((uint8_t*)&v, sizeof(v));
    return v;
}

static inline void ur_oom(void) {
    fprintf(stderr, "UR OOM: allocation failed\n");
    exit(103);
}

/* Perceus-style Reference Counting header */
typedef struct {
    uint64_t rc;
} ur_rc_hdr;

/* Optional value template: opt[T] */
#define UR_DEFINE_OPT(NAME, T) \
    typedef struct { \
        bool is_some; \
        T value; \
    } NAME; \
    static inline NAME NAME##_some(T v) { \
        NAME o; o.is_some = true; o.value = v; return o; \
    } \
    static inline NAME NAME##_none(void) { \
        NAME o; memset(&o, 0, sizeof(o)); o.is_some = false; return o; \
    }

/* Result value template: res[T, E] */
#define UR_DEFINE_RES(NAME, T, E) \
    typedef struct { \
        bool is_ok; \
        union { \
            T ok; \
            E err; \
        } data; \
    } NAME; \
    static inline NAME NAME##_ok(T v) { \
        NAME r; r.is_ok = true; r.data.ok = v; return r; \
    } \
    static inline NAME NAME##_err(E e) { \
        NAME r; r.is_ok = false; r.data.err = e; return r; \
    }

/* Perceus-RC Vec template: vec[T] with unique in-place reuse & COW on shared rc > 1 */
#define UR_DEFINE_VEC(NAME, ELEM_T, OPT_T) \
    typedef struct { \
        ur_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        ELEM_T* data; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_new(void) { \
        NAME b = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!b) ur_oom(); \
        b->hdr.rc = 1; \
        b->len = 0; \
        b->cap = 0; \
        b->data = NULL; \
        ur_rc_live_allocs++; \
        return b; \
    } \
    static inline NAME NAME##_inc(NAME v) { \
        if (v) v->hdr.rc++; \
        return v; \
    } \
    static inline void NAME##_dec(NAME v) { \
        if (!v) return; \
        if (v->hdr.rc > 1) { \
            v->hdr.rc--; \
        } else { \
            free(v->data); \
            free(v); \
            ur_rc_live_allocs--; \
        } \
    } \
    static inline NAME NAME##_ensure_unique(NAME v) { \
        if (v->hdr.rc == 1) { \
            ur_rc_in_place_reuses++; \
            return v; \
        } \
        NAME copy = NAME##_new(); \
        if (v->len > 0) { \
            copy->cap = v->len; \
            copy->len = v->len; \
            copy->data = (ELEM_T*)malloc((size_t)copy->cap * sizeof(ELEM_T)); \
            if (!copy->data) ur_oom(); \
            memcpy(copy->data, v->data, (size_t)v->len * sizeof(ELEM_T)); \
        } \
        NAME##_dec(v); \
        return copy; \
    } \
    static inline NAME NAME##_push(NAME v, ELEM_T elem) { \
        v = NAME##_ensure_unique(v); \
        if (v->len >= v->cap) { \
            int64_t ncap = v->cap == 0 ? 4 : v->cap * 2; \
            ELEM_T* ndata = (ELEM_T*)realloc(v->data, (size_t)ncap * sizeof(ELEM_T)); \
            if (!ndata) ur_oom(); \
            v->data = ndata; \
            v->cap = ncap; \
        } \
        v->data[v->len++] = elem; \
        return v; \
    } \
    static inline OPT_T NAME##_pop(NAME* vp) { \
        NAME v = *vp; \
        if (!v || v->len == 0) return OPT_T##_none(); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        ELEM_T out = v->data[--v->len]; \
        return OPT_T##_some(out); \
    } \
    static inline int64_t NAME##_len(NAME v) { \
        return v ? v->len : 0; \
    } \
    static inline OPT_T NAME##_get(NAME v, int64_t idx) { \
        if (!v || idx < 0 || idx >= v->len) return OPT_T##_none(); \
        return OPT_T##_some(v->data[idx]); \
    } \
    static inline ELEM_T NAME##_at(NAME v, int64_t idx) { \
        if (!v || idx < 0 || idx >= v->len) ur_bounds_fail(idx, v ? v->len : 0); \
        return v->data[idx]; \
    }

/* Structured Concurrency Scope (Cross-platform: Win32 threads / POSIX pthreads) */
#ifdef _WIN32
typedef struct {
    void* (*fn)(void*);
    void* arg;
} ur_win_thread_arg;

static unsigned __stdcall ur_win_thread_trampoline(void* p) {
    ur_win_thread_arg* ta = (ur_win_thread_arg*)p;
    void* (*fn)(void*) = ta->fn;
    void* arg = ta->arg;
    free(ta);
    fn(arg);
    return 0;
}

typedef struct {
    HANDLE* threads;
    int64_t len;
    int64_t cap;
} ur_scope;

static inline ur_scope ur_scope_new(void) {
    ur_scope s;
    s.threads = NULL;
    s.len = 0;
    s.cap = 0;
    return s;
}

static inline void ur_scope_spawn(ur_scope* s, void* (*fn)(void*), void* arg) {
    if (s->len >= s->cap) {
        int64_t ncap = s->cap == 0 ? 4 : s->cap * 2;
        HANDLE* nt = (HANDLE*)realloc(s->threads, (size_t)ncap * sizeof(HANDLE));
        if (!nt) ur_oom();
        s->threads = nt;
        s->cap = ncap;
    }
    ur_win_thread_arg* ta = (ur_win_thread_arg*)malloc(sizeof(ur_win_thread_arg));
    if (!ta) ur_oom();
    ta->fn = fn;
    ta->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 0, ur_win_thread_trampoline, ta, 0, NULL);
    if (h == 0) {
        free(ta);
        fprintf(stderr, "UR CONCURRENCY FAILURE: _beginthreadex failed\n");
        exit(104);
    }
    s->threads[s->len++] = (HANDLE)h;
}

static inline void ur_scope_join(ur_scope* s) {
    for (int64_t i = 0; i < s->len; i++) {
        WaitForSingleObject(s->threads[i], INFINITE);
        CloseHandle(s->threads[i]);
    }
    free(s->threads);
    s->threads = NULL;
    s->len = 0;
    s->cap = 0;
}
#else
typedef struct {
    pthread_t* threads;
    int64_t len;
    int64_t cap;
} ur_scope;

static inline ur_scope ur_scope_new(void) {
    ur_scope s;
    s.threads = NULL;
    s.len = 0;
    s.cap = 0;
    return s;
}

static inline void ur_scope_spawn(ur_scope* s, void* (*fn)(void*), void* arg) {
    if (s->len >= s->cap) {
        int64_t ncap = s->cap == 0 ? 4 : s->cap * 2;
        pthread_t* nt = (pthread_t*)realloc(s->threads, (size_t)ncap * sizeof(pthread_t));
        if (!nt) ur_oom();
        s->threads = nt;
        s->cap = ncap;
    }
    if (pthread_create(&s->threads[s->len], NULL, fn, arg) != 0) {
        fprintf(stderr, "UR CONCURRENCY FAILURE: pthread_create failed\n");
        exit(104);
    }
    s->len++;
}

static inline void ur_scope_join(ur_scope* s) {
    for (int64_t i = 0; i < s->len; i++) {
        pthread_join(s->threads[i], NULL);
    }
    free(s->threads);
    s->threads = NULL;
    s->len = 0;
    s->cap = 0;
}
#endif

/* Raw stdlib helpers used by capability-gated builtins (fs_read, fs_write, env_get) */

/* Scoped runtime capability guards (compiled from ur.toml [policy].allow_hosts / allow_paths) */
static inline bool ur_policy_host_allowed(const char* host) {
#ifdef UR_POLICY_ALLOW_HOSTS
    const char* list = UR_POLICY_ALLOW_HOSTS;
    if (!list || list[0] == '\0') return true;
    if (!host) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(host) == len && strncmp(host, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)host;
    return true;
#endif
}

static inline bool ur_path_prefix_eq(const char* path, const char* prefix, size_t len) {
    for (size_t i = 0; i < len; i++) {
        char a = path[i] == '\\' ? '/' : path[i];
        char b = prefix[i] == '\\' ? '/' : prefix[i];
        if (a == '\0' || a != b) return false;
    }
    return true;
}

static inline bool ur_policy_path_allowed(const char* path) {
#ifdef UR_POLICY_ALLOW_PATHS
    const char* list = UR_POLICY_ALLOW_PATHS;
    if (!list || list[0] == '\0') return true;
    if (!path) return false;
    if (strstr(path, "..") != NULL) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && ur_path_prefix_eq(path, p, len)) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)path;
    return true;
#endif
}

static inline char* ur_raw_fs_read(ur_str path) {
    if (!ur_policy_path_allowed(path)) return NULL;
    FILE* fp = fopen(path ? path : "", "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); ur_oom(); }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static inline int64_t ur_raw_fs_write(ur_str path, ur_str content) {
    if (!ur_policy_path_allowed(path)) return -1;
    FILE* fp = fopen(path ? path : "", "wb");
    if (!fp) return -1;
    size_t len = content ? strlen(content) : 0;
    size_t written = fwrite(content ? content : "", 1, len, fp);
    fclose(fp);
    if (written != len) return -1;
    return (int64_t)written;
}

static inline bool ur_policy_env_allowed(const char* key) {
#ifdef UR_POLICY_ALLOW_ENV
    const char* list = UR_POLICY_ALLOW_ENV;
    if (!list || list[0] == '\0') return true;
    if (!key) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(key) == len && strncmp(key, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)key;
    return true;
#endif
}

static inline bool ur_policy_cmd_allowed(const char* cmd) {
#ifdef UR_POLICY_ALLOW_CMDS
    const char* list = UR_POLICY_ALLOW_CMDS;
    if (!list || list[0] == '\0') return true;
    if (!cmd || cmd[0] == '\0') return false;
    for (const char* c = cmd; *c; c++) {
        if (*c == ';' || *c == '|' || *c == '&' || *c == '`' || *c == '$' || *c == '\n' || *c == '\r') {
            return false;
        }
    }
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && strncmp(cmd, p, len) == 0 && (cmd[len] == '\0' || cmd[len] == ' ' || cmd[len] == '\t')) {
            return true;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)cmd;
    return true;
#endif
}

static inline bool ur_fs_exists(ur_str path) {
    if (!path || !ur_policy_path_allowed(path)) return false;
    FILE* fp = fopen(path, "rb");
    if (!fp) return false;
    fclose(fp);
    return true;
}

static inline int64_t ur_raw_fs_remove(ur_str path) {
    if (!path || !ur_policy_path_allowed(path)) return -1;
    return remove(path) == 0 ? 0 : -1;
}

static inline ur_str ur_raw_env_get(ur_str key) {
    if (!key || !ur_policy_env_allowed(key)) return NULL;
    return getenv(key);
}

/* Proc stdlib helpers (requires uses [Proc], cross-platform POSIX + Win32) */
static inline char* ur_raw_proc_run(ur_str cmd) {
    if (!cmd || !ur_policy_cmd_allowed(cmd)) return NULL;
#ifdef _WIN32
    FILE* fp = _popen(cmd, "rb");
#else
    FILE* fp = popen(cmd, "r");
#endif
    if (!fp) return NULL;
    size_t cap = 256;
    size_t len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) {
#ifdef _WIN32
        _pclose(fp);
#else
        pclose(fp);
#endif
        ur_oom();
    }
    for (;;) {
        if (len + 128 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) {
                free(buf);
#ifdef _WIN32
                _pclose(fp);
#else
                pclose(fp);
#endif
                ur_oom();
            }
            buf = nb;
        }
        size_t n = fread(buf + len, 1, cap - len - 1, fp);
        len += n;
        if (n == 0) break;
    }
    buf[len] = '\0';
#ifdef _WIN32
    int st = _pclose(fp);
    if (st != 0) {
        free(buf);
        return NULL;
    }
#else
    int st = pclose(fp);
    if (st == -1 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        free(buf);
        return NULL;
    }
#endif
    return buf;
}

static inline int64_t ur_raw_proc_status(ur_str cmd) {
    if (!cmd || !ur_policy_cmd_allowed(cmd)) return -1;
#ifdef _WIN32
    FILE* fp = _popen(cmd, "rb");
#else
    FILE* fp = popen(cmd, "r");
#endif
    if (!fp) return -1;
    char sink[256];
    while (fread(sink, 1, sizeof(sink), fp) > 0) {}
#ifdef _WIN32
    int st = _pclose(fp);
    return (int64_t)st;
#else
    int st = pclose(fp);
    if (st == -1) return -1;
    if (WIFEXITED(st)) return (int64_t)WEXITSTATUS(st);
    return -1;
#endif
}

/* Net.Http stdlib helpers (Cross-platform HTTP/1.0 TCP + TLS curl client, requires uses [Net.Http]) */
#ifdef _WIN32
static inline size_t ur_win_append_quoted(char* dst, size_t pos, size_t cap, const char* s) {
    if (pos + 2 >= cap) return pos;
    dst[pos++] = '"';
    for (const char* p = s; p && *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\';
        }
        if (pos + 2 >= cap) break;
        dst[pos++] = *p;
    }
    if (pos + 1 < cap) dst[pos++] = '"';
    dst[pos] = '\0';
    return pos;
}
#endif

static inline char* ur_raw_https_curl(ur_str method, ur_str url, ur_str body) {
    const char* rest = url + 8;
    const char* slash = strchr(rest, '/');
    const char* host_end = slash ? slash : rest + strlen(rest);
    const char* colon = NULL;
    for (const char* p = rest; p < host_end; p++) {
        if (*p == ':') { colon = p; break; }
    }
    char host[256];
    size_t host_len = (size_t)((colon ? colon : host_end) - rest);
    if (host_len == 0 || host_len >= sizeof(host)) return NULL;
    memcpy(host, rest, host_len);
    host[host_len] = '\0';
    if (!ur_policy_host_allowed(host)) return NULL;
#ifdef _WIN32
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hRead = NULL, hWrite = NULL;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return NULL;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
    size_t cmd_cap = strlen(url) * 2 + (body ? strlen(body) * 2 : 0) + 128;
    char* cmdline = (char*)malloc(cmd_cap);
    if (!cmdline) { CloseHandle(hRead); CloseHandle(hWrite); ur_oom(); }
    size_t pos = 0;
    if (body && strcmp(method, "POST") == 0) {
        pos += (size_t)snprintf(cmdline, cmd_cap, "curl.exe -fsSL -X POST -d ");
        pos = ur_win_append_quoted(cmdline, pos, cmd_cap, body);
        if (pos + 1 < cmd_cap) { cmdline[pos++] = ' '; cmdline[pos] = '\0'; }
        pos = ur_win_append_quoted(cmdline, pos, cmd_cap, url);
    } else {
        pos += (size_t)snprintf(cmdline, cmd_cap, "curl.exe -fsSL ");
        pos = ur_win_append_quoted(cmdline, pos, cmd_cap, url);
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    free(cmdline);
    CloseHandle(hWrite);
    if (!ok) { CloseHandle(hRead); return NULL; }
    size_t cap = 512, len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) { CloseHandle(hRead); WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); ur_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); CloseHandle(hRead); WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); ur_oom(); }
            buf = nb;
        }
        DWORD nread = 0;
        if (!ReadFile(hRead, buf + len, (DWORD)(cap - len - 1), &nread, NULL) || nread == 0) break;
        len += (size_t)nread;
    }
    CloseHandle(hRead);
    buf[len] = '\0';
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exit_code != 0) { free(buf); return NULL; }
    return buf;
#else
    int pfd[2];
    if (pipe(pfd) != 0) return NULL;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return NULL; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        close(pfd[1]);
        if (body && strcmp(method, "POST") == 0) {
            char* argv[] = { (char*)"curl", (char*)"-fsSL", (char*)"-X", (char*)"POST", (char*)"-d", (char*)body, (char*)url, NULL };
            execvp("curl", argv);
        } else {
            char* argv[] = { (char*)"curl", (char*)"-fsSL", (char*)url, NULL };
            execvp("curl", argv);
        }
        _exit(127);
    }
    close(pfd[1]);
    size_t cap = 512, len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) { close(pfd[0]); ur_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); close(pfd[0]); ur_oom(); }
            buf = nb;
        }
        long n = (long)read(pfd[0], buf + len, cap - len - 1);
        if (n <= 0) break;
        len += (size_t)n;
    }
    close(pfd[0]);
    buf[len] = '\0';
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        free(buf);
        return NULL;
    }
    return buf;
#endif
}

static inline char* ur_raw_http_request(ur_str method, ur_str url, ur_str body) {
    if (!method || !url) return NULL;
    if (strncmp(url, "https://", 8) == 0) return ur_raw_https_curl(method, url, body);
    if (strncmp(url, "http://", 7) != 0) return NULL;
    ur_net_init();
    const char* rest = url + 7;
    const char* slash = strchr(rest, '/');
    const char* host_end = slash ? slash : rest + strlen(rest);
    const char* colon = NULL;
    for (const char* p = rest; p < host_end; p++) {
        if (*p == ':') { colon = p; break; }
    }
    char host[256];
    char port[16];
    size_t host_len = (size_t)((colon ? colon : host_end) - rest);
    if (host_len == 0 || host_len >= sizeof(host)) return NULL;
    memcpy(host, rest, host_len);
    host[host_len] = '\0';
    if (!ur_policy_host_allowed(host)) return NULL;
    if (colon) {
        size_t port_len = (size_t)(host_end - (colon + 1));
        if (port_len == 0 || port_len >= sizeof(port)) return NULL;
        memcpy(port, colon + 1, port_len);
        port[port_len] = '\0';
    } else {
        strcpy(port, "80");
    }
    const char* path = slash ? slash : "/";

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return NULL;

    ur_sock_t fd = UR_INVALID_SOCK;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd == UR_INVALID_SOCK) continue;
        if (connect(fd, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        ur_close_sock(fd);
        fd = UR_INVALID_SOCK;
    }
    freeaddrinfo(res);
    if (fd == UR_INVALID_SOCK) return NULL;

    size_t body_len = body ? strlen(body) : 0;
    size_t req_cap = strlen(method) + strlen(path) + strlen(host) + body_len + 256;
    char* req = (char*)malloc(req_cap);
    if (!req) { ur_close_sock(fd); ur_oom(); }
    int req_n = 0;
    if (body) {
        req_n = snprintf(req, req_cap,
            "%s %s HTTP/1.0\r\nHost: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
            method, path, host, body_len, body);
    } else {
        req_n = snprintf(req, req_cap,
            "%s %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
            method, path, host);
    }
    if (req_n <= 0) { free(req); ur_close_sock(fd); return NULL; }
    size_t total_sent = 0;
    while (total_sent < (size_t)req_n) {
        long s = (long)send(fd, req + total_sent, (ur_io_len_t)((size_t)req_n - total_sent), 0);
        if (s <= 0) { free(req); ur_close_sock(fd); return NULL; }
        total_sent += (size_t)s;
    }
    free(req);

    size_t cap = 512;
    size_t len = 0;
    char* resp = (char*)malloc(cap);
    if (!resp) { ur_close_sock(fd); ur_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nr = (char*)realloc(resp, cap);
            if (!nr) { free(resp); ur_close_sock(fd); ur_oom(); }
            resp = nr;
        }
        long r = (long)recv(fd, resp + len, (ur_io_len_t)(cap - len - 1), 0);
        if (r < 0) { free(resp); ur_close_sock(fd); return NULL; }
        if (r == 0) break;
        len += (size_t)r;
    }
    ur_close_sock(fd);
    resp[len] = '\0';

    if (strncmp(resp, "HTTP/", 5) != 0) { free(resp); return NULL; }
    const char* sp = strchr(resp, ' ');
    if (!sp) { free(resp); return NULL; }
    int code = atoi(sp + 1);
    if (code < 200 || code >= 400) { free(resp); return NULL; }

    char* sep = strstr(resp, "\r\n\r\n");
    if (!sep) { free(resp); return NULL; }
    char* body_start = sep + 4;
    size_t out_len = strlen(body_start);
    char* out = (char*)malloc(out_len + 1);
    if (!out) { free(resp); ur_oom(); }
    memcpy(out, body_start, out_len + 1);
    free(resp);
    return out;
}

static inline char* ur_raw_http_get(ur_str url) {
    return ur_raw_http_request("GET", url, NULL);
}

static inline char* ur_raw_http_post(ur_str url, ur_str body) {
    return ur_raw_http_request("POST", url, body ? body : "");
}


/* Key equality helpers for map[K, V] */
static inline bool ur_eq_i64(int64_t a, int64_t b) { return a == b; }
static inline bool ur_eq_bool(bool a, bool b) { return a == b; }
static inline bool ur_eq_str(ur_str a, ur_str b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

/* Perceus-RC Map template: map[K, V] with unique in-place reuse & COW on shared rc > 1 */
#define UR_DEFINE_MAP(NAME, K, V, OPT_V, EQ_FN) \
    typedef struct { \
        K key; \
        V val; \
    } NAME##_entry; \
    typedef struct { \
        ur_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        NAME##_entry* entries; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_new(void) { \
        NAME m = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!m) ur_oom(); \
        m->hdr.rc = 1; \
        m->len = 0; \
        m->cap = 0; \
        m->entries = NULL; \
        ur_rc_live_allocs++; \
        return m; \
    } \
    static inline NAME NAME##_inc(NAME m) { \
        if (m) m->hdr.rc++; \
        return m; \
    } \
    static inline void NAME##_dec(NAME m) { \
        if (!m) return; \
        if (m->hdr.rc > 1) { \
            m->hdr.rc--; \
        } else { \
            free(m->entries); \
            free(m); \
            ur_rc_live_allocs--; \
        } \
    } \
    static inline NAME NAME##_ensure_unique(NAME m) { \
        if (m->hdr.rc == 1) { \
            ur_rc_in_place_reuses++; \
            return m; \
        } \
        NAME copy = NAME##_new(); \
        if (m->len > 0) { \
            copy->cap = m->len; \
            copy->len = m->len; \
            copy->entries = (NAME##_entry*)malloc((size_t)copy->cap * sizeof(NAME##_entry)); \
            if (!copy->entries) ur_oom(); \
            memcpy(copy->entries, m->entries, (size_t)m->len * sizeof(NAME##_entry)); \
        } \
        NAME##_dec(m); \
        return copy; \
    } \
    static inline NAME NAME##_set(NAME m, K key, V val) { \
        m = NAME##_ensure_unique(m); \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) { \
                m->entries[i].val = val; \
                return m; \
            } \
        } \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 4 : m->cap * 2; \
            NAME##_entry* ne = (NAME##_entry*)realloc(m->entries, (size_t)ncap * sizeof(NAME##_entry)); \
            if (!ne) ur_oom(); \
            m->entries = ne; \
            m->cap = ncap; \
        } \
        m->entries[m->len].key = key; \
        m->entries[m->len].val = val; \
        m->len++; \
        return m; \
    } \
    static inline OPT_V NAME##_get(NAME m, K key) { \
        if (!m) return OPT_V##_none(); \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) { \
                return OPT_V##_some(m->entries[i].val); \
            } \
        } \
        return OPT_V##_none(); \
    } \
    static inline bool NAME##_has(NAME m, K key) { \
        if (!m) return false; \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) return true; \
        } \
        return false; \
    } \
    static inline OPT_V NAME##_remove(NAME* mp, K key) { \
        NAME m = *mp; \
        if (!m) return OPT_V##_none(); \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) { \
                m = NAME##_ensure_unique(m); \
                *mp = m; \
                V old = m->entries[i].val; \
                m->entries[i] = m->entries[m->len - 1]; \
                m->len--; \
                return OPT_V##_some(old); \
            } \
        } \
        return OPT_V##_none(); \
    } \
    static inline int64_t NAME##_len(NAME m) { \
        return m ? m->len : 0; \
    }


/* === Deception & Tarpit runtime helpers (v1.8) === */
static inline void ur_deception_alert(const char* tag) {
    fprintf(stderr, "UR DECEPTION ALERT: %s\n", tag ? tag : "canary-triggered");
}

static inline uint64_t ur_fnv1a_mix(uint64_t h, const char* s) {
    while (s && *s) {
        h ^= (uint64_t)(unsigned char)(*s++);
        h *= 1099511628211ULL;
    }
    return h;
}

static inline bool ur_deception_pow_verify(const char* challenge, uint64_t nonce, uint32_t zero_bits) {
    if (zero_bits == 0) return true;
    if (zero_bits > 64) return false;
    uint64_t h = ur_fnv1a_mix(14695981039346656037ULL, challenge);
    h ^= nonce;
    h *= 1099511628211ULL;
    h ^= (h >> 30);
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= (h >> 27);
    h *= 0x94d049bb133111ebULL;
    h ^= (h >> 31);
    uint64_t mask = (zero_bits == 64) ? ~0ULL : (~0ULL << (64U - zero_bits));
    return (h & mask) == 0ULL;
}

/* === Audited C99 Cryptographic Primitives & Honey Encryption (v1.6 / v1.8) === */
/* RFC 7693 BLAKE2b-256 + RFC 8439 ChaCha20/Poly1305 + HChaCha20 (XChaCha20-Poly1305) */

static inline uint32_t ur_load32_le(const uint8_t* p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void ur_store32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline uint64_t ur_load64_le(const uint8_t* p) {
    return ((uint64_t)ur_load32_le(p)) | ((uint64_t)ur_load32_le(p + 4) << 32);
}

static inline void ur_store64_le(uint8_t* p, uint64_t v) {
    ur_store32_le(p, (uint32_t)(v & 0xffffffffULL));
    ur_store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint64_t ur_rotr64_raw(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64U - n));
}

static inline uint32_t ur_rotl32_raw(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

static inline void ur_blake2b_compress(uint64_t h[8], const uint8_t block[128], uint64_t t0, uint64_t t1, bool last) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    static const uint8_t sigma[12][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
        {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
        { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
        { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
        { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
        {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
        {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
        { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
        {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}
    };
    uint64_t v[16];
    uint64_t m[16];
    for (int i = 0; i < 8; i++) {
        v[i] = h[i];
        v[i + 8] = iv[i];
    }
    v[12] ^= t0;
    v[13] ^= t1;
    if (last) v[14] = ~v[14];
    for (int i = 0; i < 16; i++) {
        m[i] = ur_load64_le(block + (size_t)i * 8U);
    }
    #define UR_B2B_G(a, b, c, d, x, y) do { \
        v[a] = v[a] + v[b] + (x); \
        v[d] = ur_rotr64_raw(v[d] ^ v[a], 32); \
        v[c] = v[c] + v[d]; \
        v[b] = ur_rotr64_raw(v[b] ^ v[c], 24); \
        v[a] = v[a] + v[b] + (y); \
        v[d] = ur_rotr64_raw(v[d] ^ v[a], 16); \
        v[c] = v[c] + v[d]; \
        v[b] = ur_rotr64_raw(v[b] ^ v[c], 63); \
    } while (0)
    for (int r = 0; r < 12; r++) {
        const uint8_t* s = sigma[r];
        UR_B2B_G(0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
        UR_B2B_G(1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
        UR_B2B_G(2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
        UR_B2B_G(3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
        UR_B2B_G(0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
        UR_B2B_G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        UR_B2B_G(2, 7,  8, 13, m[s[12]], m[s[13]]);
        UR_B2B_G(3, 4,  9, 14, m[s[14]], m[s[15]]);
    }
    #undef UR_B2B_G
    for (int i = 0; i < 8; i++) {
        h[i] ^= v[i] ^ v[i + 8];
    }
    ur_zeroize(v, sizeof(v));
    ur_zeroize(m, sizeof(m));
}

static inline void ur_blake2b_256(uint8_t out[32], const uint8_t* msg, size_t msg_len, const uint8_t* key, size_t key_len) {
    uint64_t h[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    if (key_len > 64U) key_len = 64U;
    h[0] ^= 0x01010000ULL ^ ((uint64_t)key_len << 8) ^ 32ULL;

    uint8_t buf[128];
    size_t buflen = 0;
    uint64_t t0 = 0, t1 = 0;

    if (key && key_len > 0) {
        memset(buf, 0, sizeof(buf));
        memcpy(buf, key, key_len);
        buflen = 128;
    }

    size_t pos = 0;
    while (pos < msg_len) {
        if (buflen == 128) {
            t0 += 128ULL;
            if (t0 < 128ULL) t1++;
            ur_blake2b_compress(h, buf, t0, t1, false);
            buflen = 0;
        }
        size_t take = 128U - buflen;
        if (take > msg_len - pos) take = msg_len - pos;
        memcpy(buf + buflen, msg + pos, take);
        buflen += take;
        pos += take;
    }

    t0 += (uint64_t)buflen;
    if (t0 < (uint64_t)buflen) t1++;
    if (buflen < 128U) {
        memset(buf + buflen, 0, 128U - buflen);
    }
    ur_blake2b_compress(h, buf, t0, t1, true);
    for (int i = 0; i < 4; i++) {
        ur_store64_le(out + (size_t)i * 8U, h[i]);
    }
    ur_zeroize(h, sizeof(h));
    ur_zeroize(buf, sizeof(buf));
}

static inline ur_str ur_bytes_to_hex(const uint8_t* data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    char* out = (char*)malloc(len * 2U + 1U);
    if (!out) ur_oom();
    for (size_t i = 0; i < len; i++) {
        out[i * 2U] = hex[(data[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[data[i] & 0x0fU];
    }
    out[len * 2U] = '\0';
    return out;
}

static inline int ur_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool ur_hex_decode(const char* hex, uint8_t** out_buf, size_t* out_len) {
    if (!hex) return false;
    size_t hlen = strlen(hex);
    if ((hlen & 1U) != 0U) return false;
    size_t blen = hlen / 2U;
    uint8_t* buf = (uint8_t*)malloc(blen > 0 ? blen : 1U);
    if (!buf) ur_oom();
    for (size_t i = 0; i < blen; i++) {
        int hi = ur_hex_nibble(hex[i * 2U]);
        int lo = ur_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return false;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = blen;
    return true;
}

#define UR_CHACHA_QR(x, a, b, c, d) do { \
    x[a] += x[b]; x[d] = ur_rotl32_raw(x[d] ^ x[a], 16); \
    x[c] += x[d]; x[b] = ur_rotl32_raw(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = ur_rotl32_raw(x[d] ^ x[a],  8); \
    x[c] += x[d]; x[b] = ur_rotl32_raw(x[b] ^ x[c],  7); \
} while (0)

static inline void ur_hchacha20(uint8_t subkey[32], const uint8_t key[32], const uint8_t nonce16[16]) {
    uint32_t x[16];
    x[0] = 0x61707865U; x[1] = 0x3320646eU; x[2] = 0x79622d32U; x[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) x[4 + i] = ur_load32_le(key + (size_t)i * 4U);
    for (int i = 0; i < 4; i++) x[12 + i] = ur_load32_le(nonce16 + (size_t)i * 4U);
    for (int i = 0; i < 10; i++) {
        UR_CHACHA_QR(x, 0, 4,  8, 12);
        UR_CHACHA_QR(x, 1, 5,  9, 13);
        UR_CHACHA_QR(x, 2, 6, 10, 14);
        UR_CHACHA_QR(x, 3, 7, 11, 15);
        UR_CHACHA_QR(x, 0, 5, 10, 15);
        UR_CHACHA_QR(x, 1, 6, 11, 12);
        UR_CHACHA_QR(x, 2, 7,  8, 13);
        UR_CHACHA_QR(x, 3, 4,  9, 14);
    }
    for (int i = 0; i < 4; i++) ur_store32_le(subkey + (size_t)i * 4U, x[i]);
    for (int i = 0; i < 4; i++) ur_store32_le(subkey + 16U + (size_t)i * 4U, x[12 + i]);
    ur_zeroize(x, sizeof(x));
}

static inline void ur_chacha20_block(uint8_t out[64], const uint8_t key[32], uint32_t counter, const uint8_t nonce12[12]) {
    uint32_t st[16];
    uint32_t x[16];
    st[0] = 0x61707865U; st[1] = 0x3320646eU; st[2] = 0x79622d32U; st[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) st[4 + i] = ur_load32_le(key + (size_t)i * 4U);
    st[12] = counter;
    for (int i = 0; i < 3; i++) st[13 + i] = ur_load32_le(nonce12 + (size_t)i * 4U);
    memcpy(x, st, sizeof(st));
    for (int i = 0; i < 10; i++) {
        UR_CHACHA_QR(x, 0, 4,  8, 12);
        UR_CHACHA_QR(x, 1, 5,  9, 13);
        UR_CHACHA_QR(x, 2, 6, 10, 14);
        UR_CHACHA_QR(x, 3, 7, 11, 15);
        UR_CHACHA_QR(x, 0, 5, 10, 15);
        UR_CHACHA_QR(x, 1, 6, 11, 12);
        UR_CHACHA_QR(x, 2, 7,  8, 13);
        UR_CHACHA_QR(x, 3, 4,  9, 14);
    }
    for (int i = 0; i < 16; i++) ur_store32_le(out + (size_t)i * 4U, x[i] + st[i]);
    ur_zeroize(st, sizeof(st));
    ur_zeroize(x, sizeof(x));
}

#undef UR_CHACHA_QR

static inline void ur_chacha20_xor(uint8_t* out, const uint8_t* in, size_t len, const uint8_t key[32], uint32_t counter, const uint8_t nonce12[12]) {
    uint8_t ks[64];
    size_t pos = 0;
    while (pos < len) {
        ur_chacha20_block(ks, key, counter++, nonce12);
        size_t take = len - pos;
        if (take > 64U) take = 64U;
        for (size_t i = 0; i < take; i++) {
            out[pos + i] = in[pos + i] ^ ks[i];
        }
        pos += take;
    }
    ur_zeroize(ks, sizeof(ks));
}

/* Portable strict ISO C99 Poly1305 (26-bit limbs, constant-time, no __uint128_t) */
static inline void ur_poly1305_mac(uint8_t tag[16], const uint8_t* msg, size_t len, const uint8_t key[32]) {
    uint32_t r0 = (ur_load32_le(key +  0)) & 0x3ffffffU;
    uint32_t r1 = (ur_load32_le(key +  3) >> 2) & 0x3ffff03U;
    uint32_t r2 = (ur_load32_le(key +  6) >> 4) & 0x3ffc0ffU;
    uint32_t r3 = (ur_load32_le(key +  9) >> 6) & 0x3f03fffU;
    uint32_t r4 = (ur_load32_le(key + 12) >> 8) & 0x00fffffU;

    uint32_t s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

    size_t pos = 0;
    while (pos < len) {
        uint8_t blk[16];
        size_t take = len - pos;
        bool full = (take >= 16U);
        if (full) {
            memcpy(blk, msg + pos, 16U);
            pos += 16U;
        } else {
            memset(blk, 0, sizeof(blk));
            memcpy(blk, msg + pos, take);
            blk[take] = 1U;
            pos = len;
        }
        h0 += (ur_load32_le(blk +  0)) & 0x3ffffffU;
        h1 += (ur_load32_le(blk +  3) >> 2) & 0x3ffffffU;
        h2 += (ur_load32_le(blk +  6) >> 4) & 0x3ffffffU;
        h3 += (ur_load32_le(blk +  9) >> 6) & 0x3ffffffU;
        h4 += (ur_load32_le(blk + 12) >> 8) | (full ? (1U << 24) : 0U);

        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffU; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffU; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffU; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffU; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffU; h0 += c * 5U;
        c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;
    }

    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffU; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffU; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffU; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffU; h0 += c * 5U;
    c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

    uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x3ffffffU;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffU;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffU;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffU;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    h0 = (h0)       | (h1 << 26);
    h1 = (h1 >>  6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 <<  8);

    uint64_t f;
    f = (uint64_t)h0 + ur_load32_le(key + 16);                h0 = (uint32_t)f;
    f = (uint64_t)h1 + ur_load32_le(key + 20) + (f >> 32);    h1 = (uint32_t)f;
    f = (uint64_t)h2 + ur_load32_le(key + 24) + (f >> 32);    h2 = (uint32_t)f;
    f = (uint64_t)h3 + ur_load32_le(key + 28) + (f >> 32);    h3 = (uint32_t)f;

    ur_store32_le(tag +  0, h0);
    ur_store32_le(tag +  4, h1);
    ur_store32_le(tag +  8, h2);
    ur_store32_le(tag + 12, h3);
}

static inline void ur_xchacha_poly_tag(uint8_t tag[16], const uint8_t poly_key[32], const uint8_t* ct, size_t ct_len) {
    size_t pad = (16U - (ct_len % 16U)) % 16U;
    size_t mac_len = ct_len + pad + 16U;
    uint8_t* mac_in = (uint8_t*)calloc(mac_len, 1U);
    if (!mac_in) ur_oom();
    if (ct_len > 0) memcpy(mac_in, ct, ct_len);
    ur_store64_le(mac_in + ct_len + pad, 0ULL);
    ur_store64_le(mac_in + ct_len + pad + 8U, (uint64_t)ct_len);
    ur_poly1305_mac(tag, mac_in, mac_len, poly_key);
    ur_zeroize(mac_in, mac_len);
    free(mac_in);
}

static inline ur_str ur_crypto_aead_encrypt_raw(const uint8_t key[32], const uint8_t nonce[24], ur_str plaintext) {
    const uint8_t* pt = (const uint8_t*)(plaintext ? plaintext : "");
    size_t pt_len = strlen((const char*)pt);
    uint8_t subkey[32];
    uint8_t nonce12[12];
    uint8_t poly_block[64];
    ur_hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);
    ur_chacha20_block(poly_block, subkey, 0U, nonce12);

    uint8_t* out = (uint8_t*)malloc(pt_len + 16U);
    if (!out) ur_oom();
    ur_chacha20_xor(out, pt, pt_len, subkey, 1U, nonce12);
    ur_xchacha_poly_tag(out + pt_len, poly_block, out, pt_len);
    ur_str hex = ur_bytes_to_hex(out, pt_len + 16U);

    ur_zeroize(subkey, sizeof(subkey));
    ur_zeroize(poly_block, sizeof(poly_block));
    ur_zeroize(out, pt_len + 16U);
    free(out);
    return hex;
}

static inline char* ur_crypto_aead_decrypt_raw(const uint8_t key[32], const uint8_t nonce[24], ur_str ct_hex) {
    uint8_t* raw = NULL;
    size_t raw_len = 0;
    if (!ur_hex_decode(ct_hex, &raw, &raw_len) || raw_len < 16U) {
        free(raw);
        return NULL;
    }
    size_t pt_len = raw_len - 16U;
    uint8_t subkey[32];
    uint8_t nonce12[12];
    uint8_t poly_block[64];
    uint8_t expected_tag[16];
    ur_hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);
    ur_chacha20_block(poly_block, subkey, 0U, nonce12);
    ur_xchacha_poly_tag(expected_tag, poly_block, raw, pt_len);

    bool ok = ur_ct_eq_mem(expected_tag, raw + pt_len, 16U);
    char* pt = NULL;
    if (ok) {
        pt = (char*)malloc(pt_len + 1U);
        if (!pt) ur_oom();
        ur_chacha20_xor((uint8_t*)pt, raw, pt_len, subkey, 1U, nonce12);
        pt[pt_len] = '\0';
    }
    ur_zeroize(subkey, sizeof(subkey));
    ur_zeroize(poly_block, sizeof(poly_block));
    ur_zeroize(expected_tag, sizeof(expected_tag));
    ur_zeroize(raw, raw_len);
    free(raw);
    return pt;
}

static inline void ur_crypto_kdf_raw(uint8_t out[32], ur_str password, const uint8_t salt[16], uint32_t rounds) {
    const uint8_t* pw = (const uint8_t*)(password ? password : "");
    size_t pw_len = strlen((const char*)pw);
    uint8_t state[32];
    uint8_t seed_buf[16 + 4];
    memcpy(seed_buf, salt, 16U);
    ur_store32_le(seed_buf + 16U, rounds);
    ur_blake2b_256(state, pw, pw_len, seed_buf, sizeof(seed_buf));
    uint32_t iters = rounds == 0U ? 1U : rounds;
    uint8_t step_in[32 + 16 + 4];
    for (uint32_t r = 0; r < iters; r++) {
        memcpy(step_in, state, 32U);
        memcpy(step_in + 32U, salt, 16U);
        ur_store32_le(step_in + 48U, r);
        ur_blake2b_256(state, step_in, sizeof(step_in), NULL, 0U);
    }
    memcpy(out, state, 32U);
    ur_zeroize(state, sizeof(state));
    ur_zeroize(seed_buf, sizeof(seed_buf));
    ur_zeroize(step_in, sizeof(step_in));
}

static inline ur_str ur_honey_decrypt_raw(const uint8_t key[32], const uint8_t nonce[24], ur_str ct_hex, ur_str decoy_prefix) {
    char* real = ur_crypto_aead_decrypt_raw(key, nonce, ct_hex);
    if (real) return real;
    /* Honey Encryption: wrong key yields deterministic, plausible decoy instead of an error oracle */
    uint8_t digest[32];
    const char* ct = ct_hex ? ct_hex : "";
    size_t ct_len = strlen(ct);
    uint8_t* material = (uint8_t*)malloc(24U + ct_len);
    if (!material) ur_oom();
    memcpy(material, nonce, 24U);
    if (ct_len > 0) memcpy(material + 24U, ct, ct_len);
    ur_blake2b_256(digest, material, 24U + ct_len, key, 32U);
    ur_zeroize(material, 24U + ct_len);
    free(material);
    ur_str tail = ur_bytes_to_hex(digest, 16U);
    ur_zeroize(digest, sizeof(digest));
    return ur_str_concat(decoy_prefix ? decoy_prefix : "ur_canary_", tail);
}

/* === v2.0 AI-Native, ML Vector Math & Bounded Autonomy Runtime Helpers === */

static inline bool ur_policy_ai_model_allowed(const char* model) {
#ifdef UR_POLICY_AI_ALLOW_MODELS
    const char* list = UR_POLICY_AI_ALLOW_MODELS;
    if (!list || list[0] == '\0') return true;
    if (!model || model[0] == '\0') return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(model) == len && strncmp(model, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)model;
    return true;
#endif
}

static inline char* ur_raw_ai_infer(ur_str model, ur_str prompt) {
    if (!ur_policy_ai_model_allowed(model)) return NULL;
    const char* mock = getenv("UR_AI_MOCK");
    if (mock) {
        size_t n = strlen(mock);
        char* out = (char*)malloc(n + 1U);
        if (!out) ur_oom();
        memcpy(out, mock, n + 1U);
        return out;
    }
    const char* endpoint = getenv("UR_AI_ENDPOINT");
    if (endpoint && endpoint[0] != '\0') {
#ifdef UR_POLICY_AI_LOCAL_ONLY
        if (strncmp(endpoint, "http://127.0.0.1", 16) != 0 &&
            strncmp(endpoint, "http://localhost", 16) != 0) {
            return NULL;
        }
#endif
        const char* m = model ? model : "default";
        const char* p = prompt ? prompt : "";
        size_t body_cap = strlen(m) + strlen(p) + 64U;
        char* body = (char*)malloc(body_cap);
        if (!body) ur_oom();
        snprintf(body, body_cap, "{\"model\":\"%s\",\"prompt\":\"%s\",\"stream\":false}", m, p);
        char* resp = ur_raw_http_post(endpoint, body);
        free(body);
        return resp;
    }
    /* Deterministic offline local echo response when no external endpoint is configured */
    const char* m = model ? model : "local";
    const char* p = prompt ? prompt : "";
    size_t cap = strlen(m) + strlen(p) + 16U;
    char* out = (char*)malloc(cap);
    if (!out) ur_oom();
    snprintf(out, cap, "[%s] %s", m, p);
    return out;
}

static inline char* ur_raw_ai_infer_retry(ur_str model, ur_str prompt, ur_str fallback_model, int64_t max_retries) {
    int64_t tries = max_retries < 1 ? 1 : max_retries;
    for (int64_t i = 0; i < tries; i++) {
        char* r = ur_raw_ai_infer(model, prompt);
        if (r) return r;
    }
    if (fallback_model && fallback_model[0] != '\0') {
        return ur_raw_ai_infer(fallback_model, prompt);
    }
    return NULL;
}

static inline double ur_f64_sqrt_portable(double x) {
    if (x <= 0.0) return 0.0;
    double g = x > 1.0 ? x : 1.0;
    for (int i = 0; i < 40; i++) {
        double next = 0.5 * (g + x / g);
        if (next == g) break;
        g = next;
    }
    return g;
}

static inline bool ur_human_approve(ur_str action, ur_str detail) {
    fprintf(stderr, "UR HUMAN APPROVAL REQUEST [%s]: %s\n",
            action ? action : "action", detail ? detail : "");
    const char* auto_env = getenv("UR_AUTO_APPROVE");
    if (auto_env && (strcmp(auto_env, "1") == 0 || strcmp(auto_env, "true") == 0)) {
        return true;
    }
    if (auto_env && (strcmp(auto_env, "0") == 0 || strcmp(auto_env, "false") == 0)) {
        return false;
    }
    char buf[32];
    if (!fgets(buf, (int)sizeof(buf), stdin)) return false;
    return buf[0] == 'y' || buf[0] == 'Y';
}

static inline bool ur_autonomy_budget_check(int64_t step, int64_t max_steps) {
    return step >= 0 && max_steps > 0 && step < max_steps;
}


/* === Scoped Arena Reclaimer for Long-Running Servers/Daemons (v2.1) === */
typedef struct ur_arena_node {
    struct ur_arena_node* prev;
    void* ptr;
    uint64_t id;
} ur_arena_node_t;

#if defined(_MSC_VER)
static __declspec(thread) ur_arena_node_t* ur_arena_head = NULL;
static __declspec(thread) uint64_t ur_arena_seq = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local ur_arena_node_t* ur_arena_head = NULL;
static _Thread_local uint64_t ur_arena_seq = 0;
#else
static __thread ur_arena_node_t* ur_arena_head = NULL;
static __thread uint64_t ur_arena_seq = 0;
#endif

static inline uint64_t ur_arena_mark(void) {
    return ur_arena_seq;
}

static inline void* ur_arena_track(void* ptr) {
    if (!ptr) return NULL;
    ur_arena_node_t* node = (ur_arena_node_t*)malloc(sizeof(ur_arena_node_t));
    if (!node) return ptr;
    node->prev = ur_arena_head;
    node->ptr = ptr;
    node->id = ++ur_arena_seq;
    ur_arena_head = node;
    return ptr;
}

static inline void ur_arena_reset(uint64_t mark) {
    while (ur_arena_head && ur_arena_head->id > mark) {
        ur_arena_node_t* n = ur_arena_head;
        ur_arena_head = n->prev;
        free(n->ptr);
        free(n);
    }
}


/* === Cross-OS Signals & Practical Text/JSON Stdlib (v2.1) === */
#if defined(_WIN32)
static volatile LONG ur_sig_interrupted = 0;
static BOOL WINAPI ur_console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        InterlockedExchange(&ur_sig_interrupted, 1);
        return TRUE;
    }
    return FALSE;
}
static inline void ur_signal_trap_int(void) {
    SetConsoleCtrlHandler(ur_console_ctrl_handler, TRUE);
}
static inline bool ur_signal_interrupted(void) {
    return InterlockedCompareExchange(&ur_sig_interrupted, 0, 0) != 0;
}
#else
#include <signal.h>
static volatile sig_atomic_t ur_sig_interrupted = 0;
static void ur_posix_sig_handler(int sig) {
    (void)sig;
    ur_sig_interrupted = 1;
}
static inline void ur_signal_trap_int(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = ur_posix_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Clear SA_RESTART for instant shutdown wakeup */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}
static inline bool ur_signal_interrupted(void) {
    return ur_sig_interrupted != 0;
}
#endif

static inline bool ur_str_ends_with(const char* s, const char* suffix) {
    if (!s || !suffix) return false;
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen > slen) return false;
    return memcmp(s + (slen - xlen), suffix, xlen) == 0;
}

static inline const char* ur_json_escape(const char* s) {
    if (!s) return "";
    size_t len = strlen(s);
    size_t cap = len * 2 + 1;
    char* out = (char*)ur_arena_track(malloc(cap));
    if (!out) return "";
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  out[j++] = '\\'; out[j++] = '"';  break;
            case '\\': out[j++] = '\\'; out[j++] = '\\'; break;
            case '\n': out[j++] = '\\'; out[j++] = 'n';  break;
            case '\r': out[j++] = '\\'; out[j++] = 'r';  break;
            case '\t': out[j++] = '\\'; out[j++] = 't';  break;
            default:   out[j++] = (char)c; break;
        }
    }
    out[j] = '\0';
    return out;
}


/* === Multiplexed Non-Blocking TCP Readiness & Reactor Helpers (v2.2) === */
#ifndef _WIN32
#include <sys/select.h>
#endif
static inline int64_t ur_tcp_listen(int64_t port) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    if (listen(s, 64) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(s);
        return -1;
    }
    if (listen(s, 64) < 0) {
        close(s);
        return -1;
    }
    return (int64_t)s;
#endif
}

static inline int64_t ur_tcp_accept_timeout(int64_t listener, int64_t timeout_ms) {
    if (listener < 0) return -1;
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    SOCKET ls = (SOCKET)listener;
    FD_SET(ls, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000);
    tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
    int r = select(0, &rfds, NULL, NULL, &tv);
    if (r <= 0 || !FD_ISSET(ls, &rfds)) return -1;
    SOCKET cs = accept(ls, NULL, NULL);
    return cs == INVALID_SOCKET ? -1 : (int64_t)cs;
#else
    int ls = (int)listener;
    if (ls >= FD_SETSIZE) return -1;
    FD_SET(ls, &rfds);
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
    int r = select(ls + 1, &rfds, NULL, NULL, &tv);
    if (r <= 0 || !FD_ISSET(ls, &rfds)) return -1;
    int cs = accept(ls, NULL, NULL);
    return cs < 0 ? -1 : (int64_t)cs;
#endif
}

static inline void ur_tcp_close(int64_t fd) {
    if (fd < 0) return;
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close((int)fd);
#endif
}

static inline void ur_io_poll_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
#endif
}

static inline int64_t ur_http_set_sock_timeouts(int64_t fd, int64_t read_ms, int64_t write_ms) {
    if (fd < 0 || read_ms < 0 || write_ms < 0) return -1;
    if (read_ms > 300000) read_ms = 300000;
    if (write_ms > 300000) write_ms = 300000;
#ifdef _WIN32
    SOCKET sock = (SOCKET)fd;
    DWORD r = (DWORD)read_ms;
    DWORD w = (DWORD)write_ms;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&r, (int)sizeof(r)) != 0) return -1;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&w, (int)sizeof(w)) != 0) return -1;
#else
    int sock = (int)fd;
    struct timeval tv;
    tv.tv_sec = (time_t)(read_ms / 1000);
    tv.tv_usec = (suseconds_t)((read_ms % 1000) * 1000);
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) return -1;
    tv.tv_sec = (time_t)(write_ms / 1000);
    tv.tv_usec = (suseconds_t)((write_ms % 1000) * 1000);
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) return -1;
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        (void)setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
    }
#endif
#endif
    return 0;
}

static inline char* ur_raw_tcp_read_timeout(int64_t fd, int64_t max_bytes, int64_t timeout_ms) {
    if (fd < 0 || max_bytes < 0 || timeout_ms < 0) return NULL;
    if (max_bytes > 16777216) return NULL; /* 16 MiB OOM cap */
    if (timeout_ms > 300000) timeout_ms = 300000;
    if (max_bytes == 0) {
        char* empty = (char*)ur_arena_track(malloc(1));
        if (empty) empty[0] = '\0';
        return empty;
    }
    if (ur_signal_interrupted()) return NULL;
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    SOCKET sock = (SOCKET)fd;
    FD_SET(sock, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000);
    tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
    int r = select(0, &rfds, NULL, NULL, &tv);
#else
    int sock = (int)fd;
    if (sock >= FD_SETSIZE) return NULL;
    FD_SET(sock, &rfds);
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
    int r = select(sock + 1, &rfds, NULL, NULL, &tv);
#endif
    if (r <= 0 || !FD_ISSET(sock, &rfds)) return NULL;
    size_t want = (size_t)max_bytes;
    char* buf = (char*)malloc(want + 1);
    if (!buf) return NULL;
#ifdef _WIN32
    int n = recv(sock, buf, (int)want, 0);
#else
    ssize_t n = recv(sock, buf, want, 0);
#endif
    if (n < 0) {
        free(buf);
        return NULL;
    }
    buf[(size_t)n] = '\0';
    return (char*)ur_arena_track(buf);
}

static inline int64_t ur_raw_tcp_write_all_timeout(int64_t fd, const char* data, int64_t timeout_ms) {
    if (fd < 0 || !data || timeout_ms < 0) return -1;
    if (timeout_ms > 300000) timeout_ms = 300000;
    size_t len = strlen(data);
    size_t sent = 0;
    while (sent < len) {
        if (ur_signal_interrupted()) return -1;
        fd_set wfds;
        FD_ZERO(&wfds);
#ifdef _WIN32
        SOCKET sock = (SOCKET)fd;
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000);
        tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
        int r = select(0, NULL, &wfds, NULL, &tv);
#else
        int sock = (int)fd;
        if (sock >= FD_SETSIZE) return -1;
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (time_t)(timeout_ms / 1000);
        tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
        int r = select(sock + 1, NULL, &wfds, NULL, &tv);
#endif
        if (r <= 0 || !FD_ISSET(sock, &wfds)) return -1;
#ifdef _WIN32
        int n = send(sock, data + sent, (int)(len - sent), 0);
#elif defined(MSG_NOSIGNAL)
        ssize_t n = send(sock, data + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = send(sock, data + sent, len - sent, 0);
#endif
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return (int64_t)sent;
}

#endif /* UR_RT_H */
