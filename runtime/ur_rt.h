#ifndef UR_RT_H
#define UR_RT_H

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

typedef const char* ur_str;

static inline void ur_print(ur_str s) {
    printf("%s\n", s ? s : "");
}

static inline void ur_print_i64(int64_t n) {
    printf("%lld\n", (long long)n);
}

static inline void ur_print_bool(bool b) {
    printf("%s\n", b ? "true" : "false");
}

static inline void ur_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
    fprintf(stderr, "UR CONTRACT FAILURE [%s] in %s (line %d): %s\n", kind, fn_name, line, expr);
    exit(101);
}

/* Placeholder Perceus-style RC header for v0.2 heap values */
typedef struct {
    uint64_t rc;
} ur_rc_hdr;

#endif /* UR_RT_H */
