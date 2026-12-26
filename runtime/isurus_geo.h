/* Native Geospatial Geohash, Haversine & Radius Search Index for Isurus (strict ISO C99).
 *
 * Features:
 *   - Pure C99 math (sin, cos, sqrt, atan, atan2, floor) with NO <math.h> / NO -lm
 *     (accuracy < 1e-12 across normal domains, well under the < 1e-7 target)
 *   - Base32 Geohash encoder & decoder (precision 1..12, bounding box & center)
 *   - Exact table-based 8-direction neighbor calculation (N, NE, E, SE, S, SW, W, NW)
 *   - WGS-84 Haversine great-circle distance in meters & bounding-box predicates
 *   - Dynamic geospatial index (add/update, remove, radius K-NN search)
 *     sorted deterministically by (distance_m asc, id asc)
 *   - Zero external dependencies; co-includable with isurus_rt.h
 *   - Compiles cleanly with: cc -std=c99 -Wall -Wextra -Werror -pthread
 */

#ifndef ISURUS_GEO_H
#define ISURUS_GEO_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --- Constants --- */
#define ISURUS_GEO_PI                 3.141592653589793238462643383279502884
#define ISURUS_GEO_TWO_PI             6.283185307179586476925286766559005768
#define ISURUS_GEO_HALF_PI            1.570796326794896619231321691639751442
#define ISURUS_GEO_QUARTER_PI         0.785398163397448309615660845819875721
#define ISURUS_GEO_SIXTH_PI           0.523598775598298873077107230546583814
#define ISURUS_GEO_DEG_TO_RAD         0.017453292519943295769236907684886127
#define ISURUS_GEO_EARTH_RADIUS_M     6371008.8 /* IUGG mean WGS-84 radius in meters */

#define ISURUS_GEO_HASH_MIN_PRECISION 1
#define ISURUS_GEO_HASH_MAX_PRECISION 12
#define ISURUS_GEO_HASH_BUF_SIZE      (ISURUS_GEO_HASH_MAX_PRECISION + 1)

/* --- Status codes --- */
#define ISURUS_GEO_OK            0
#define ISURUS_GEO_ERR_ARG      (-1)
#define ISURUS_GEO_ERR_NOMEM    (-2)
#define ISURUS_GEO_ERR_NOTFOUND (-3)

/* --- Compass directions for 8-neighbor geohash lookup --- */
typedef enum {
    ISURUS_GEO_DIR_N  = 0,
    ISURUS_GEO_DIR_NE = 1,
    ISURUS_GEO_DIR_E  = 2,
    ISURUS_GEO_DIR_SE = 3,
    ISURUS_GEO_DIR_S  = 4,
    ISURUS_GEO_DIR_SW = 5,
    ISURUS_GEO_DIR_W  = 6,
    ISURUS_GEO_DIR_NW = 7
} isurus_geo_dir_t;

/* --- Geometry types --- */
typedef struct {
    double lat;
    double lon;
} isurus_geo_point_t;

typedef struct {
    double min_lat;
    double max_lat;
    double min_lon;
    double max_lon;
} isurus_geo_bbox_t;

/* --- Radius search result --- */
typedef struct {
    uint64_t id;
    double   lat;
    double   lon;
    double   distance_m;
} isurus_geo_result_t;

/* --- Internal index entry --- */
typedef struct {
    uint64_t id;
    double   lat;
    double   lon;
    char     geohash[ISURUS_GEO_HASH_BUF_SIZE];
    bool     active;
} isurus_geo_entry_t;

/* --- Dynamic geospatial index --- */
typedef struct {
    isurus_geo_entry_t* entries;
    size_t              entries_len;
    size_t              entries_cap;
    size_t              active_count;

    /* Open-addressing map: id -> slot + 1 (0 = empty, SIZE_MAX = tombstone) */
    uint64_t* map_keys;
    size_t*   map_vals;
    size_t    map_cap;
    size_t    map_used;
} isurus_geo_index_t;

/* ============================================================================
 * Pure C99 math helpers (no <math.h> / no -lm required)
 * ============================================================================ */
static inline double isurus_geo_abs(double x) {
    return x < 0.0 ? -x : x;
}

static inline bool isurus_geo_isfinite(double x) {
    /* IEEE-754: NaN != NaN, and Inf - Inf is NaN */
    return (x == x) && ((x - x) == 0.0);
}

static inline double isurus_geo_floor(double x) {
    int64_t i;
    if (!isurus_geo_isfinite(x)) return x;
    if (x >= 9007199254740992.0 || x <= -9007199254740992.0) return x;
    i = (int64_t)x;
    if ((double)i > x) i--;
    return (double)i;
}

static inline double isurus_geo_sqrt(double x) {
    double m = x;
    double scale = 1.0;
    double g;
    int iter;

    if (!isurus_geo_isfinite(x) || x <= 0.0) {
        return 0.0;
    }

    /* Range reduce into [0.25, 4.0) via factors of 4 (scale by 2). */
    while (m >= 1048576.0) {
        m *= (1.0 / 1048576.0);
        scale *= 1024.0;
    }
    while (m < (1.0 / 1048576.0)) {
        m *= 1048576.0;
        scale *= (1.0 / 1024.0);
    }
    while (m >= 4.0) {
        m *= 0.25;
        scale *= 2.0;
    }
    while (m < 0.25) {
        m *= 4.0;
        scale *= 0.5;
    }

    /* Linear initial guess on [0.25, 4.0), then Newton-Raphson iterations. */
    g = 0.5 * (m + 1.0);
    for (iter = 0; iter < 10; iter++) {
        g = 0.5 * (g + m / g);
    }
    return g * scale;
}

static inline double isurus_geo_sin_poly(double x) {
    double x2 = x * x;
    /* Horner evaluation of sin(x) Taylor polynomial through x^15 / 15! */
    return x * (1.0 - x2 * ((1.0 / 6.0)
             - x2 * ((1.0 / 120.0)
             - x2 * ((1.0 / 5040.0)
             - x2 * ((1.0 / 362880.0)
             - x2 * ((1.0 / 39916800.0)
             - x2 * ((1.0 / 6227020800.0)
             - x2 * (1.0 / 1307674368000.0))))))));
}

static inline double isurus_geo_cos_poly(double x) {
    double x2 = x * x;
    /* Horner evaluation of cos(x) Taylor polynomial through x^14 / 14! */
    return 1.0 - x2 * (0.5
             - x2 * ((1.0 / 24.0)
             - x2 * ((1.0 / 720.0)
             - x2 * ((1.0 / 40320.0)
             - x2 * ((1.0 / 3628800.0)
             - x2 * ((1.0 / 479001600.0)
             - x2 * (1.0 / 87178291200.0)))))));
}

static inline double isurus_geo_reduce_pi(double x) {
    double k = isurus_geo_floor((x + ISURUS_GEO_PI) / ISURUS_GEO_TWO_PI);
    return x - k * ISURUS_GEO_TWO_PI;
}

static inline double isurus_geo_sin(double x) {
    double r, sign = 1.0;
    if (!isurus_geo_isfinite(x)) return 0.0;
    r = isurus_geo_reduce_pi(x);
    if (r < 0.0) {
        r = -r;
        sign = -1.0;
    }
    if (r > ISURUS_GEO_HALF_PI) {
        r = ISURUS_GEO_PI - r;
    }
    if (r > ISURUS_GEO_QUARTER_PI) {
        return sign * isurus_geo_cos_poly(ISURUS_GEO_HALF_PI - r);
    }
    return sign * isurus_geo_sin_poly(r);
}

static inline double isurus_geo_cos(double x) {
    double r, sign = 1.0;
    if (!isurus_geo_isfinite(x)) return 0.0;
    r = isurus_geo_reduce_pi(x);
    if (r < 0.0) {
        r = -r;
    }
    if (r > ISURUS_GEO_HALF_PI) {
        r = ISURUS_GEO_PI - r;
        sign = -1.0;
    }
    if (r > ISURUS_GEO_QUARTER_PI) {
        return sign * isurus_geo_sin_poly(ISURUS_GEO_HALF_PI - r);
    }
    return sign * isurus_geo_cos_poly(r);
}

static inline double isurus_geo_atan(double x) {
    /* tan(pi/12) = 2 - sqrt(3), tan(pi/6) = 1 / sqrt(3) */
    static const double TAN_PI_12 = 0.267949192431122706472553658494127633;
    static const double SQRT3     = 1.732050807568877293527446341505872367;
    double sign = 1.0;
    bool recip = false;
    bool shifted = false;
    double t, t2, res;

    if (!isurus_geo_isfinite(x)) return 0.0;
    if (x < 0.0) {
        sign = -1.0;
        x = -x;
    }
    if (x > 1.0) {
        x = 1.0 / x;
        recip = true;
    }
    if (x > TAN_PI_12) {
        x = (SQRT3 * x - 1.0) / (SQRT3 + x);
        shifted = true;
    }

    t = x;
    t2 = t * t;
    /* Taylor series on |t| <= tan(pi/12) ≈ 0.26795 through t^19 / 19 (< 1e-13 error) */
    res = t * (1.0 - t2 * ((1.0 / 3.0)
             - t2 * ((1.0 / 5.0)
             - t2 * ((1.0 / 7.0)
             - t2 * ((1.0 / 9.0)
             - t2 * ((1.0 / 11.0)
             - t2 * ((1.0 / 13.0)
             - t2 * ((1.0 / 15.0)
             - t2 * ((1.0 / 17.0)
             - t2 * (1.0 / 19.0))))))))));

    if (shifted) res += ISURUS_GEO_SIXTH_PI;
    if (recip)   res = ISURUS_GEO_HALF_PI - res;
    return sign * res;
}

static inline double isurus_geo_atan2(double y, double x) {
    if (!isurus_geo_isfinite(y) || !isurus_geo_isfinite(x)) {
        return 0.0;
    }
    if (x > 0.0) {
        return isurus_geo_atan(y / x);
    }
    if (x < 0.0) {
        if (y >= 0.0) return isurus_geo_atan(y / x) + ISURUS_GEO_PI;
        return isurus_geo_atan(y / x) - ISURUS_GEO_PI;
    }
    /* x == 0.0 */
    if (y > 0.0) return ISURUS_GEO_HALF_PI;
    if (y < 0.0) return -ISURUS_GEO_HALF_PI;
    return 0.0;
}

static inline bool isurus_geo_valid_latlon(double lat, double lon) {
    return isurus_geo_isfinite(lat) &&
           isurus_geo_isfinite(lon) &&
           lat >= -90.0 && lat <= 90.0 &&
           lon >= -180.0 && lon <= 180.0;
}

/* ============================================================================
 * Base32 Geohash encoder, decoder & 8-direction neighbors
 * ============================================================================ */
static inline const char* isurus_geo_base32_alphabet(void) {
    return "0123456789bcdefghjkmnpqrstuvwxyz";
}

static inline int isurus_geo_base32_val(char c) {
    static const int8_t tbl[128] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
         0, 1, 2, 3, 4, 5, 6, 7, 8, 9,-1,-1,-1,-1,-1,-1,
        -1,-1,10,11,12,13,14,15,16,-1,17,18,-1,19,20,-1,
        21,22,23,24,25,26,27,28,29,30,31,-1,-1,-1,-1,-1,
        -1,-1,10,11,12,13,14,15,16,-1,17,18,-1,19,20,-1,
        21,22,23,24,25,26,27,28,29,30,31,-1,-1,-1,-1,-1
    };
    unsigned char uc = (unsigned char)c;
    if (uc >= 128u) return -1;
    return (int)tbl[uc];
}

static inline int isurus_geo_hash_encode(
    double lat,
    double lon,
    int precision,
    char* out,
    size_t out_cap
) {
    const char* alpha = isurus_geo_base32_alphabet();
    double min_lat = -90.0, max_lat = 90.0;
    double min_lon = -180.0, max_lon = 180.0;
    bool is_even = true;
    int bit = 0;
    int ch = 0;
    size_t idx = 0;

    if (!out || !isurus_geo_valid_latlon(lat, lon)) {
        return ISURUS_GEO_ERR_ARG;
    }
    if (precision < ISURUS_GEO_HASH_MIN_PRECISION ||
        precision > ISURUS_GEO_HASH_MAX_PRECISION) {
        return ISURUS_GEO_ERR_ARG;
    }
    if (out_cap < (size_t)precision + 1u) {
        return ISURUS_GEO_ERR_ARG;
    }

    while (idx < (size_t)precision) {
        if (is_even) {
            double mid = 0.5 * (min_lon + max_lon);
            if (lon >= mid) {
                ch = (ch << 1) | 1;
                min_lon = mid;
            } else {
                ch = (ch << 1);
                max_lon = mid;
            }
        } else {
            double mid = 0.5 * (min_lat + max_lat);
            if (lat >= mid) {
                ch = (ch << 1) | 1;
                min_lat = mid;
            } else {
                ch = (ch << 1);
                max_lat = mid;
            }
        }
        is_even = !is_even;
        bit++;
        if (bit == 5) {
            out[idx++] = alpha[ch];
            bit = 0;
            ch = 0;
        }
    }
    out[idx] = '\0';
    return ISURUS_GEO_OK;
}

static inline int isurus_geo_hash_decode_bbox(
    const char* hash,
    isurus_geo_bbox_t* out_bbox
) {
    double min_lat = -90.0, max_lat = 90.0;
    double min_lon = -180.0, max_lon = 180.0;
    bool is_even = true;
    size_t len, i;

    if (!hash || !out_bbox) {
        return ISURUS_GEO_ERR_ARG;
    }
    len = strlen(hash);
    if (len < (size_t)ISURUS_GEO_HASH_MIN_PRECISION ||
        len > (size_t)ISURUS_GEO_HASH_MAX_PRECISION) {
        return ISURUS_GEO_ERR_ARG;
    }

    for (i = 0; i < len; i++) {
        int val = isurus_geo_base32_val(hash[i]);
        int mask;
        if (val < 0) return ISURUS_GEO_ERR_ARG;
        for (mask = 16; mask >= 1; mask >>= 1) {
            if (is_even) {
                double mid = 0.5 * (min_lon + max_lon);
                if (val & mask) min_lon = mid;
                else            max_lon = mid;
            } else {
                double mid = 0.5 * (min_lat + max_lat);
                if (val & mask) min_lat = mid;
                else            max_lat = mid;
            }
            is_even = !is_even;
        }
    }

    out_bbox->min_lat = min_lat;
    out_bbox->max_lat = max_lat;
    out_bbox->min_lon = min_lon;
    out_bbox->max_lon = max_lon;
    return ISURUS_GEO_OK;
}

static inline int isurus_geo_hash_decode(
    const char* hash,
    double* out_lat,
    double* out_lon
) {
    isurus_geo_bbox_t bbox;
    int rc;
    if (!out_lat || !out_lon) return ISURUS_GEO_ERR_ARG;
    rc = isurus_geo_hash_decode_bbox(hash, &bbox);
    if (rc != ISURUS_GEO_OK) return rc;
    *out_lat = 0.5 * (bbox.min_lat + bbox.max_lat);
    *out_lon = 0.5 * (bbox.min_lon + bbox.max_lon);
    return ISURUS_GEO_OK;
}

/* Cardinal neighbor helper using standard Gustavo Niemeyer tables.
 * cardinal: 0=N, 1=E, 2=S, 3=W.
 * Supports antimeridian wrapping cleanly with zero floating-point drift.
 */
static inline int isurus_geo_hash_neighbor_cardinal(
    const char* hash,
    int cardinal,
    char* out,
    size_t out_cap
) {
    static const char* const neighbor_tbl[4][2] = {
        /* N */ { "p0r21436x8zb9dcf5h7kjnmqesgutwvy", "bc01fg45238967deuvhjyznpkmstqrwx" },
        /* E */ { "bc01fg45238967deuvhjyznpkmstqrwx", "p0r21436x8zb9dcf5h7kjnmqesgutwvy" },
        /* S */ { "14365h7k9dcfesgujnmqp0r2twvyx8zb", "238967debc01fg45kmstqrwxuvhjyznp" },
        /* W */ { "238967debc01fg45kmstqrwxuvhjyznp", "14365h7k9dcfesgujnmqp0r2twvyx8zb" }
    };
    static const char* const border_tbl[4][2] = {
        /* N */ { "prxz",     "bcfguvyz" },
        /* E */ { "bcfguvyz", "prxz"     },
        /* S */ { "028b",     "0145hjnp" },
        /* W */ { "0145hjnp", "028b"     }
    };
    const char* alpha = isurus_geo_base32_alphabet();
    char work[ISURUS_GEO_HASH_BUF_SIZE];
    size_t len, i;
    int pos;

    if (!hash || !out || cardinal < 0 || cardinal > 3) {
        return ISURUS_GEO_ERR_ARG;
    }
    len = strlen(hash);
    if (len < (size_t)ISURUS_GEO_HASH_MIN_PRECISION ||
        len > (size_t)ISURUS_GEO_HASH_MAX_PRECISION) {
        return ISURUS_GEO_ERR_ARG;
    }
    if (out_cap < len + 1u) {
        return ISURUS_GEO_ERR_ARG;
    }

    for (i = 0; i < len; i++) {
        int val = isurus_geo_base32_val(hash[i]);
        if (val < 0) return ISURUS_GEO_ERR_ARG;
        work[i] = alpha[val];
    }
    work[len] = '\0';

    for (pos = (int)len - 1; pos >= 0; pos--) {
        char last = work[pos];
        int type = (pos + 1) & 1; /* odd 1-based length -> type 1, even -> type 0 */
        const char* found = strchr(neighbor_tbl[cardinal][type], last);
        int idx;
        if (!found) return ISURUS_GEO_ERR_ARG;
        idx = (int)(found - neighbor_tbl[cardinal][type]);
        work[pos] = alpha[idx];
        if (!strchr(border_tbl[cardinal][type], last)) {
            break;
        }
    }

    memcpy(out, work, len + 1u);
    return ISURUS_GEO_OK;
}

static inline int isurus_geo_hash_neighbor(
    const char* hash,
    isurus_geo_dir_t dir,
    char* out,
    size_t out_cap
) {
    char tmp[ISURUS_GEO_HASH_BUF_SIZE];
    int rc;
    switch (dir) {
        case ISURUS_GEO_DIR_N:  return isurus_geo_hash_neighbor_cardinal(hash, 0, out, out_cap);
        case ISURUS_GEO_DIR_E:  return isurus_geo_hash_neighbor_cardinal(hash, 1, out, out_cap);
        case ISURUS_GEO_DIR_S:  return isurus_geo_hash_neighbor_cardinal(hash, 2, out, out_cap);
        case ISURUS_GEO_DIR_W:  return isurus_geo_hash_neighbor_cardinal(hash, 3, out, out_cap);
        case ISURUS_GEO_DIR_NE:
            rc = isurus_geo_hash_neighbor_cardinal(hash, 0, tmp, sizeof(tmp));
            if (rc != ISURUS_GEO_OK) return rc;
            return isurus_geo_hash_neighbor_cardinal(tmp, 1, out, out_cap);
        case ISURUS_GEO_DIR_SE:
            rc = isurus_geo_hash_neighbor_cardinal(hash, 2, tmp, sizeof(tmp));
            if (rc != ISURUS_GEO_OK) return rc;
            return isurus_geo_hash_neighbor_cardinal(tmp, 1, out, out_cap);
        case ISURUS_GEO_DIR_SW:
            rc = isurus_geo_hash_neighbor_cardinal(hash, 2, tmp, sizeof(tmp));
            if (rc != ISURUS_GEO_OK) return rc;
            return isurus_geo_hash_neighbor_cardinal(tmp, 3, out, out_cap);
        case ISURUS_GEO_DIR_NW:
            rc = isurus_geo_hash_neighbor_cardinal(hash, 0, tmp, sizeof(tmp));
            if (rc != ISURUS_GEO_OK) return rc;
            return isurus_geo_hash_neighbor_cardinal(tmp, 3, out, out_cap);
        default:
            return ISURUS_GEO_ERR_ARG;
    }
}

/* ============================================================================
 * WGS-84 Haversine distance & bounding-box predicates
 * ============================================================================ */
static inline double isurus_geo_distance_m(
    double lat1,
    double lon1,
    double lat2,
    double lon2
) {
    double rlat1, rlat2, dlat, dlon;
    double sin_dlat, sin_dlon, a, c;

    if (!isurus_geo_valid_latlon(lat1, lon1) ||
        !isurus_geo_valid_latlon(lat2, lon2)) {
        return -1.0;
    }

    rlat1 = lat1 * ISURUS_GEO_DEG_TO_RAD;
    rlat2 = lat2 * ISURUS_GEO_DEG_TO_RAD;
    dlat = (lat2 - lat1) * ISURUS_GEO_DEG_TO_RAD;
    dlon = (lon2 - lon1) * ISURUS_GEO_DEG_TO_RAD;

    sin_dlat = isurus_geo_sin(dlat * 0.5);
    sin_dlon = isurus_geo_sin(dlon * 0.5);

    a = sin_dlat * sin_dlat +
        isurus_geo_cos(rlat1) * isurus_geo_cos(rlat2) * sin_dlon * sin_dlon;
    if (a < 0.0) a = 0.0;
    if (a > 1.0) a = 1.0;

    c = 2.0 * isurus_geo_atan2(isurus_geo_sqrt(a), isurus_geo_sqrt(1.0 - a));
    return ISURUS_GEO_EARTH_RADIUS_M * c;
}

static inline bool isurus_geo_bbox_contains(
    const isurus_geo_bbox_t* bbox,
    double lat,
    double lon
) {
    if (!bbox || !isurus_geo_valid_latlon(lat, lon)) {
        return false;
    }
    if (lat < bbox->min_lat || lat > bbox->max_lat) {
        return false;
    }
    if (bbox->min_lon <= bbox->max_lon) {
        return lon >= bbox->min_lon && lon <= bbox->max_lon;
    }
    /* Antimeridian-crossing bounding box */
    return lon >= bbox->min_lon || lon <= bbox->max_lon;
}

static inline bool isurus_geo_bbox_intersects(
    const isurus_geo_bbox_t* a,
    const isurus_geo_bbox_t* b
) {
    if (!a || !b) return false;
    if (a->max_lat < b->min_lat || b->max_lat < a->min_lat) {
        return false;
    }
    if (a->min_lon <= a->max_lon && b->min_lon <= b->max_lon) {
        return !(a->max_lon < b->min_lon || b->max_lon < a->min_lon);
    }
    return true;
}

/* ============================================================================
 * Dynamic Geospatial Index
 * ============================================================================ */
static inline uint64_t isurus_geo_hash_u64(uint64_t x) {
    x += UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static inline int isurus_geo_index_init(isurus_geo_index_t* idx) {
    if (!idx) return ISURUS_GEO_ERR_ARG;
    memset(idx, 0, sizeof(*idx));
    return ISURUS_GEO_OK;
}

static inline void isurus_geo_index_free(isurus_geo_index_t* idx) {
    if (!idx) return;
    free(idx->entries);
    free(idx->map_keys);
    free(idx->map_vals);
    memset(idx, 0, sizeof(*idx));
}

static inline size_t isurus_geo_index_count(const isurus_geo_index_t* idx) {
    if (!idx) return 0u;
    return idx->active_count;
}

static inline int isurus_geo_index_rehash(isurus_geo_index_t* idx, size_t new_cap) {
    uint64_t* new_keys = (uint64_t*)malloc(new_cap * sizeof(uint64_t));
    size_t*   new_vals = (size_t*)calloc(new_cap, sizeof(size_t));
    size_t i, mask = new_cap - 1u, used = 0u;

    if (!new_keys || !new_vals) {
        free(new_keys);
        free(new_vals);
        return ISURUS_GEO_ERR_NOMEM;
    }

    for (i = 0; i < idx->entries_len; i++) {
        if (!idx->entries[i].active) continue;
        size_t pos = (size_t)(isurus_geo_hash_u64(idx->entries[i].id) & mask);
        while (new_vals[pos] != 0u) {
            pos = (pos + 1u) & mask;
        }
        new_keys[pos] = idx->entries[i].id;
        new_vals[pos] = i + 1u;
        used++;
    }

    free(idx->map_keys);
    free(idx->map_vals);
    idx->map_keys = new_keys;
    idx->map_vals = new_vals;
    idx->map_cap = new_cap;
    idx->map_used = used;
    return ISURUS_GEO_OK;
}

static inline size_t isurus_geo_index_find_map_pos(
    const isurus_geo_index_t* idx,
    uint64_t id,
    bool* out_found
) {
    size_t mask, pos, first_tomb = SIZE_MAX;
    *out_found = false;
    if (idx->map_cap == 0u) return SIZE_MAX;

    mask = idx->map_cap - 1u;
    pos = (size_t)(isurus_geo_hash_u64(id) & mask);
    for (;;) {
        size_t val = idx->map_vals[pos];
        if (val == 0u) {
            return first_tomb != SIZE_MAX ? first_tomb : pos;
        }
        if (val == SIZE_MAX) {
            if (first_tomb == SIZE_MAX) first_tomb = pos;
        } else if (idx->map_keys[pos] == id) {
            *out_found = true;
            return pos;
        }
        pos = (pos + 1u) & mask;
    }
}

static inline int isurus_geo_index_add(
    isurus_geo_index_t* idx,
    uint64_t id,
    double lat,
    double lon
) {
    char hash[ISURUS_GEO_HASH_BUF_SIZE];
    bool found = false;
    size_t pos;
    int rc;

    if (!idx || !isurus_geo_valid_latlon(lat, lon)) {
        return ISURUS_GEO_ERR_ARG;
    }

    rc = isurus_geo_hash_encode(lat, lon, ISURUS_GEO_HASH_MAX_PRECISION, hash, sizeof(hash));
    if (rc != ISURUS_GEO_OK) return rc;

    if (idx->map_cap == 0u) {
        rc = isurus_geo_index_rehash(idx, 16u);
        if (rc != ISURUS_GEO_OK) return rc;
    } else if ((idx->map_used + 1u) * 10u >= idx->map_cap * 7u) {
        rc = isurus_geo_index_rehash(idx, idx->map_cap * 2u);
        if (rc != ISURUS_GEO_OK) return rc;
    }

    pos = isurus_geo_index_find_map_pos(idx, id, &found);
    if (found) {
        size_t slot = idx->map_vals[pos] - 1u;
        idx->entries[slot].lat = lat;
        idx->entries[slot].lon = lon;
        memcpy(idx->entries[slot].geohash, hash, sizeof(hash));
        return ISURUS_GEO_OK;
    }

    if (idx->entries_len == idx->entries_cap) {
        size_t new_cap = idx->entries_cap == 0u ? 16u : idx->entries_cap * 2u;
        isurus_geo_entry_t* grown = (isurus_geo_entry_t*)realloc(
            idx->entries,
            new_cap * sizeof(isurus_geo_entry_t)
        );
        if (!grown) return ISURUS_GEO_ERR_NOMEM;
        idx->entries = grown;
        idx->entries_cap = new_cap;
    }

    {
        size_t slot = idx->entries_len++;
        idx->entries[slot].id = id;
        idx->entries[slot].lat = lat;
        idx->entries[slot].lon = lon;
        memcpy(idx->entries[slot].geohash, hash, sizeof(hash));
        idx->entries[slot].active = true;

        if (idx->map_vals[pos] == 0u) {
            idx->map_used++;
        }
        idx->map_keys[pos] = id;
        idx->map_vals[pos] = slot + 1u;
        idx->active_count++;
    }
    return ISURUS_GEO_OK;
}

static inline int isurus_geo_index_remove(
    isurus_geo_index_t* idx,
    uint64_t id
) {
    bool found = false;
    size_t pos, slot;

    if (!idx) return ISURUS_GEO_ERR_ARG;
    pos = isurus_geo_index_find_map_pos(idx, id, &found);
    if (!found) return ISURUS_GEO_ERR_NOTFOUND;

    slot = idx->map_vals[pos] - 1u;
    idx->entries[slot].active = false;
    idx->map_vals[pos] = SIZE_MAX; /* tombstone */
    idx->active_count--;
    return ISURUS_GEO_OK;
}

static inline int isurus_geo_result_cmp(const void* a, const void* b) {
    const isurus_geo_result_t* ra = (const isurus_geo_result_t*)a;
    const isurus_geo_result_t* rb = (const isurus_geo_result_t*)b;
    if (ra->distance_m < rb->distance_m) return -1;
    if (ra->distance_m > rb->distance_m) return 1;
    if (ra->id < rb->id) return -1;
    if (ra->id > rb->id) return 1;
    return 0;
}

static inline int isurus_geo_index_radius_search(
    const isurus_geo_index_t* idx,
    double lat,
    double lon,
    double radius_m,
    isurus_geo_result_t* out_results,
    size_t max_results
) {
    isurus_geo_result_t* hits = NULL;
    size_t hits_len = 0u;
    size_t hits_cap = 0u;
    size_t i, to_copy;
    double max_dlat;

    if (!idx || !isurus_geo_valid_latlon(lat, lon) ||
        !isurus_geo_isfinite(radius_m) || radius_m < 0.0) {
        return ISURUS_GEO_ERR_ARG;
    }
    if (max_results == 0u || !out_results || idx->active_count == 0u) {
        return 0;
    }

    /* Conservative latitude degree bound (~111.195 km/deg on mean sphere) */
    max_dlat = (radius_m / (ISURUS_GEO_EARTH_RADIUS_M * ISURUS_GEO_DEG_TO_RAD)) * 1.001 + 1e-6;

    for (i = 0; i < idx->entries_len; i++) {
        const isurus_geo_entry_t* e = &idx->entries[i];
        double dist;
        if (!e->active) continue;
        if (isurus_geo_abs(e->lat - lat) > max_dlat) continue;

        dist = isurus_geo_distance_m(lat, lon, e->lat, e->lon);
        if (dist >= 0.0 && dist <= radius_m) {
            if (hits_len == hits_cap) {
                size_t new_cap = hits_cap == 0u ? 16u : hits_cap * 2u;
                isurus_geo_result_t* grown = (isurus_geo_result_t*)realloc(
                    hits,
                    new_cap * sizeof(isurus_geo_result_t)
                );
                if (!grown) {
                    free(hits);
                    return ISURUS_GEO_ERR_NOMEM;
                }
                hits = grown;
                hits_cap = new_cap;
            }
            hits[hits_len].id = e->id;
            hits[hits_len].lat = e->lat;
            hits[hits_len].lon = e->lon;
            hits[hits_len].distance_m = dist;
            hits_len++;
        }
    }

    if (hits_len > 1u) {
        qsort(hits, hits_len, sizeof(isurus_geo_result_t), isurus_geo_result_cmp);
    }

    to_copy = hits_len < max_results ? hits_len : max_results;
    if (to_copy > 0u) {
        memcpy(out_results, hits, to_copy * sizeof(isurus_geo_result_t));
    }
    free(hits);
    return (int)to_copy;
}

#ifdef __cplusplus
}
#endif

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* ISURUS_GEO_H */
