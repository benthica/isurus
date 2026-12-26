#include "isurus_rt.h"
#include "isurus_geo.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define GEO_CHECK(cond, msg)                                                  \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static double make_nan(void) {
    volatile double z = 0.0;
    return z / z;
}

static double make_inf(void) {
    volatile double z = 0.0;
    return 1.0 / z;
}

static void test_math_accuracy(void) {
    /* sqrt */
    GEO_CHECK(isurus_geo_abs(isurus_geo_sqrt(0.0) - 0.0) < 1e-12, "sqrt(0)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sqrt(1.0) - 1.0) < 1e-12, "sqrt(1)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sqrt(2.0) - 1.41421356237309504880) < 1e-12, "sqrt(2)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sqrt(0.25) - 0.5) < 1e-12, "sqrt(0.25)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sqrt(1e-8) - 1e-4) < 1e-12, "sqrt(1e-8)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sqrt(1e10) - 1e5) < 1e-7, "sqrt(1e10)");
    GEO_CHECK(isurus_geo_sqrt(-1.0) == 0.0, "sqrt(-1) safe");

    /* sin & cos */
    GEO_CHECK(isurus_geo_abs(isurus_geo_sin(0.0)) < 1e-12, "sin(0)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_cos(0.0) - 1.0) < 1e-12, "cos(0)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sin(ISURUS_GEO_HALF_PI) - 1.0) < 1e-12, "sin(pi/2)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_cos(ISURUS_GEO_HALF_PI)) < 1e-12, "cos(pi/2)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sin(ISURUS_GEO_PI)) < 1e-12, "sin(pi)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_cos(ISURUS_GEO_PI) + 1.0) < 1e-12, "cos(pi)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sin(ISURUS_GEO_SIXTH_PI) - 0.5) < 1e-12, "sin(pi/6)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_cos(ISURUS_GEO_SIXTH_PI) - 0.86602540378443864676) < 1e-12, "cos(pi/6)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sin(-ISURUS_GEO_QUARTER_PI) + 0.70710678118654752440) < 1e-12, "sin(-pi/4)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_cos(-ISURUS_GEO_QUARTER_PI) - 0.70710678118654752440) < 1e-12, "cos(-pi/4)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_sin(100.0 * ISURUS_GEO_TWO_PI + ISURUS_GEO_SIXTH_PI) - 0.5) < 1e-10, "sin range reduction");

    /* Pythagorean identity across angles */
    {
        int deg;
        for (deg = -720; deg <= 720; deg += 15) {
            double r = (double)deg * ISURUS_GEO_DEG_TO_RAD;
            double s = isurus_geo_sin(r);
            double c = isurus_geo_cos(r);
            GEO_CHECK(isurus_geo_abs(s * s + c * c - 1.0) < 1e-12, "sin^2 + cos^2 == 1");
        }
    }

    /* atan2 */
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(0.0, 1.0) - 0.0) < 1e-12, "atan2(0, 1)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(1.0, 1.0) - ISURUS_GEO_QUARTER_PI) < 1e-12, "atan2(1, 1)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(1.0, 0.0) - ISURUS_GEO_HALF_PI) < 1e-12, "atan2(1, 0)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(-1.0, 0.0) + ISURUS_GEO_HALF_PI) < 1e-12, "atan2(-1, 0)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(0.0, -1.0) - ISURUS_GEO_PI) < 1e-12, "atan2(0, -1)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(-1.0, -1.0) + 3.0 * ISURUS_GEO_QUARTER_PI) < 1e-12, "atan2(-1, -1)");
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(1.0, 1.73205080756887729352) - ISURUS_GEO_SIXTH_PI) < 1e-12, "atan2(1, sqrt(3))");
    GEO_CHECK(isurus_geo_abs(isurus_geo_atan2(1.73205080756887729352, 1.0) - (ISURUS_GEO_PI / 3.0)) < 1e-12, "atan2(sqrt(3), 1)");
    GEO_CHECK(isurus_geo_atan2(0.0, 0.0) == 0.0, "atan2(0, 0)");
}

static void test_geohash_vectors_and_roundtrip(void) {
    char hash[ISURUS_GEO_HASH_BUF_SIZE];
    isurus_geo_bbox_t bbox;
    double dlat, dlon;
    int p;

    /* Bangkok: 13.7563, 100.5018 -> w4rq... */
    GEO_CHECK(isurus_geo_hash_encode(13.7563, 100.5018, 9, hash, sizeof(hash)) == ISURUS_GEO_OK, "encode BKK");
    GEO_CHECK(strncmp(hash, "w4rq", 4) == 0, "BKK prefix is w4rq");
    GEO_CHECK(strlen(hash) == 9, "BKK len == 9");

    /* San Francisco: 37.7749, -122.4194 -> 9q8yy... */
    GEO_CHECK(isurus_geo_hash_encode(37.7749, -122.4194, 9, hash, sizeof(hash)) == ISURUS_GEO_OK, "encode SF");
    GEO_CHECK(strncmp(hash, "9q8yy", 5) == 0, "SF prefix is 9q8yy");
    GEO_CHECK(strlen(hash) == 9, "SF len == 9");

    /* Known classic vector: 57.64911, 10.40744 -> u4pruydqqvj */
    GEO_CHECK(isurus_geo_hash_encode(57.64911, 10.40744, 11, hash, sizeof(hash)) == ISURUS_GEO_OK, "encode u4pruydqqvj");
    GEO_CHECK(strcmp(hash, "u4pruydqqvj") == 0, "matches official vector u4pruydqqvj");

    /* Precision 1..12 roundtrip for Bangkok & SF */
    for (p = ISURUS_GEO_HASH_MIN_PRECISION; p <= ISURUS_GEO_HASH_MAX_PRECISION; p++) {
        GEO_CHECK(isurus_geo_hash_encode(13.7563, 100.5018, p, hash, sizeof(hash)) == ISURUS_GEO_OK, "BKK encode p");
        GEO_CHECK((int)strlen(hash) == p, "encoded len == p");
        GEO_CHECK(isurus_geo_hash_decode_bbox(hash, &bbox) == ISURUS_GEO_OK, "BKK decode bbox p");
        GEO_CHECK(isurus_geo_bbox_contains(&bbox, 13.7563, 100.5018), "bbox contains original BKK");
        GEO_CHECK(isurus_geo_hash_decode(hash, &dlat, &dlon) == ISURUS_GEO_OK, "BKK decode center p");
        GEO_CHECK(isurus_geo_abs(dlat - 13.7563) <= 0.5 * (bbox.max_lat - bbox.min_lat) + 1e-12, "center lat error bounded");
        GEO_CHECK(isurus_geo_abs(dlon - 100.5018) <= 0.5 * (bbox.max_lon - bbox.min_lon) + 1e-12, "center lon error bounded");
    }

    /* Case-insensitive decode */
    GEO_CHECK(isurus_geo_hash_decode("W4RQP", &dlat, &dlon) == ISURUS_GEO_OK, "uppercase decode ok");
    GEO_CHECK(isurus_geo_hash_decode("w4rqp", &dlat, &dlon) == ISURUS_GEO_OK, "lowercase decode ok");

    /* Invalid inputs */
    GEO_CHECK(isurus_geo_hash_encode(91.0, 0.0, 5, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "lat > 90 rejected");
    GEO_CHECK(isurus_geo_hash_encode(-91.0, 0.0, 5, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "lat < -90 rejected");
    GEO_CHECK(isurus_geo_hash_encode(0.0, 181.0, 5, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "lon > 180 rejected");
    GEO_CHECK(isurus_geo_hash_encode(0.0, -181.0, 5, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "lon < -180 rejected");
    GEO_CHECK(isurus_geo_hash_encode(make_nan(), 0.0, 5, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "NaN lat rejected");
    GEO_CHECK(isurus_geo_hash_encode(0.0, make_inf(), 5, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "Inf lon rejected");
    GEO_CHECK(isurus_geo_hash_encode(0.0, 0.0, 0, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "precision 0 rejected");
    GEO_CHECK(isurus_geo_hash_encode(0.0, 0.0, 13, hash, sizeof(hash)) == ISURUS_GEO_ERR_ARG, "precision 13 rejected");
    GEO_CHECK(isurus_geo_hash_encode(0.0, 0.0, 5, hash, 5) == ISURUS_GEO_ERR_ARG, "small buf rejected");
    GEO_CHECK(isurus_geo_hash_decode("w4a0", &dlat, &dlon) == ISURUS_GEO_ERR_ARG, "invalid char 'a' rejected");
    GEO_CHECK(isurus_geo_hash_decode("w4i0", &dlat, &dlon) == ISURUS_GEO_ERR_ARG, "invalid char 'i' rejected");
    GEO_CHECK(isurus_geo_hash_decode("w4l0", &dlat, &dlon) == ISURUS_GEO_ERR_ARG, "invalid char 'l' rejected");
    GEO_CHECK(isurus_geo_hash_decode("w4o0", &dlat, &dlon) == ISURUS_GEO_ERR_ARG, "invalid char 'o' rejected");
    GEO_CHECK(isurus_geo_hash_decode("", &dlat, &dlon) == ISURUS_GEO_ERR_ARG, "empty hash rejected");
}

static void test_geohash_neighbors(void) {
    static const isurus_geo_dir_t opp[8] = {
        ISURUS_GEO_DIR_S,  /* N  -> S  */
        ISURUS_GEO_DIR_SW, /* NE -> SW */
        ISURUS_GEO_DIR_W,  /* E  -> W  */
        ISURUS_GEO_DIR_NW, /* SE -> NW */
        ISURUS_GEO_DIR_N,  /* S  -> N  */
        ISURUS_GEO_DIR_NE, /* SW -> NE */
        ISURUS_GEO_DIR_E,  /* W  -> E  */
        ISURUS_GEO_DIR_SE  /* NW -> SE */
    };
    const char* center = "w4rqpn";
    char nb[8][ISURUS_GEO_HASH_BUF_SIZE];
    char back[ISURUS_GEO_HASH_BUF_SIZE];
    isurus_geo_bbox_t cb, nb_box;
    int i, j;

    GEO_CHECK(isurus_geo_hash_decode_bbox(center, &cb) == ISURUS_GEO_OK, "decode center bbox");
    for (i = 0; i < 8; i++) {
        GEO_CHECK(isurus_geo_hash_neighbor(center, (isurus_geo_dir_t)i, nb[i], sizeof(nb[i])) == ISURUS_GEO_OK, "neighbor ok");
        GEO_CHECK(strcmp(nb[i], center) != 0, "neighbor != center");
        GEO_CHECK(isurus_geo_hash_neighbor(nb[i], opp[i], back, sizeof(back)) == ISURUS_GEO_OK, "opposite neighbor ok");
        GEO_CHECK(strcmp(back, center) == 0, "inverse neighbor returns center");
        GEO_CHECK(isurus_geo_hash_decode_bbox(nb[i], &nb_box) == ISURUS_GEO_OK, "neighbor bbox ok");
        GEO_CHECK(isurus_geo_bbox_intersects(&cb, &nb_box), "neighbor bbox touches center bbox");
        for (j = i + 1; j < 8; j++) {
            GEO_CHECK(strcmp(nb[i], nb[j]) != 0, "all 8 neighbors distinct");
        }
    }

    /* Antimeridian wrapping */
    {
        char west_edge[ISURUS_GEO_HASH_BUF_SIZE];
        char east_nb[ISURUS_GEO_HASH_BUF_SIZE];
        double elat, elon;
        GEO_CHECK(isurus_geo_hash_encode(0.0, 179.99, 6, west_edge, sizeof(west_edge)) == ISURUS_GEO_OK, "encode near +180");
        GEO_CHECK(isurus_geo_hash_neighbor(west_edge, ISURUS_GEO_DIR_E, east_nb, sizeof(east_nb)) == ISURUS_GEO_OK, "wrap E across +180");
        GEO_CHECK(isurus_geo_hash_decode(east_nb, &elat, &elon) == ISURUS_GEO_OK, "decode wrapped E");
        GEO_CHECK(elon < -179.0, "wrapped E lands near -180");
    }
}

static void test_haversine_distances(void) {
    double d_nyc_lon = isurus_geo_distance_m(40.7128, -74.0060, 51.5074, -0.1278);
    double d_bkk_cnx = isurus_geo_distance_m(13.7563, 100.5018, 18.7883, 98.9853);
    double d_same    = isurus_geo_distance_m(13.7563, 100.5018, 13.7563, 100.5018);
    double d_sym     = isurus_geo_distance_m(51.5074, -0.1278, 40.7128, -74.0060);
    double d_anti    = isurus_geo_distance_m(0.0, 0.0, 0.0, 180.0);

    GEO_CHECK(d_same == 0.0, "same point distance == 0");
    GEO_CHECK(isurus_geo_abs(d_nyc_lon - d_sym) < 1e-6, "distance symmetry");
    /* NYC to London ~ 5570.2 km */
    GEO_CHECK(d_nyc_lon > 5565000.0 && d_nyc_lon < 5575000.0, "NYC-London ~5570 km");
    /* Bangkok to Chiang Mai ~ 582.6 km */
    GEO_CHECK(d_bkk_cnx > 580000.0 && d_bkk_cnx < 586000.0, "Bangkok-Chiang Mai ~583 km");
    /* Half circumference ~ 20,015.1 km */
    GEO_CHECK(isurus_geo_abs(d_anti - ISURUS_GEO_PI * ISURUS_GEO_EARTH_RADIUS_M) < 1e-3, "antipodal distance == pi*R");

    /* Invalid coordinates */
    GEO_CHECK(isurus_geo_distance_m(91.0, 0.0, 0.0, 0.0) < 0.0, "invalid lat1 rejected");
    GEO_CHECK(isurus_geo_distance_m(0.0, 0.0, 0.0, -181.0) < 0.0, "invalid lon2 rejected");
    GEO_CHECK(isurus_geo_distance_m(make_nan(), 0.0, 0.0, 0.0) < 0.0, "NaN rejected");
}

static void test_geo_index(void) {
    isurus_geo_index_t idx;
    isurus_geo_result_t res[16];
    int n, i;

    GEO_CHECK(isurus_geo_index_init(&idx) == ISURUS_GEO_OK, "index init ok");
    GEO_CHECK(isurus_geo_index_count(&idx) == 0, "empty index count == 0");

    /* Invalid lat/lon rejected */
    GEO_CHECK(isurus_geo_index_add(&idx, 1, 95.0, 100.0) == ISURUS_GEO_ERR_ARG, "index rejects invalid lat");
    GEO_CHECK(isurus_geo_index_add(&idx, 1, 13.7, -200.0) == ISURUS_GEO_ERR_ARG, "index rejects invalid lon");
    GEO_CHECK(isurus_geo_index_count(&idx) == 0, "count still 0 after rejected adds");

    /* Insert Bangkok landmarks + tie-break pair at identical coordinates */
    GEO_CHECK(isurus_geo_index_add(&idx, 10, 13.7563, 100.5018) == ISURUS_GEO_OK, "add 10 (center)");
    GEO_CHECK(isurus_geo_index_add(&idx, 30, 13.7600, 100.5018) == ISURUS_GEO_OK, "add 30 (tie-high)");
    GEO_CHECK(isurus_geo_index_add(&idx, 20, 13.7600, 100.5018) == ISURUS_GEO_OK, "add 20 (tie-low)");
    GEO_CHECK(isurus_geo_index_add(&idx, 40, 13.7462, 100.5347) == ISURUS_GEO_OK, "add 40 (Siam ~3.7km)");
    GEO_CHECK(isurus_geo_index_add(&idx, 50, 18.7883, 98.9853) == ISURUS_GEO_OK, "add 50 (Chiang Mai ~583km)");
    GEO_CHECK(isurus_geo_index_count(&idx) == 5, "count == 5");

    /* Search 5 km radius around Bangkok center */
    n = isurus_geo_index_radius_search(&idx, 13.7563, 100.5018, 5000.0, res, 16);
    GEO_CHECK(n == 4, "4 points within 5km");
    GEO_CHECK(res[0].id == 10 && res[0].distance_m == 0.0, "center is first with dist 0");
    /* Equal distance tie must sort by id asc: 20 before 30 */
    GEO_CHECK(res[1].id == 20 && res[2].id == 30, "tie breaks by id asc");
    GEO_CHECK(isurus_geo_abs(res[1].distance_m - res[2].distance_m) < 1e-12, "tied distances equal");
    GEO_CHECK(res[3].id == 40, "Siam is 4th");

    /* max_results K-NN truncation */
    n = isurus_geo_index_radius_search(&idx, 13.7563, 100.5018, 5000.0, res, 2);
    GEO_CHECK(n == 2 && res[0].id == 10 && res[1].id == 20, "K-NN limit to 2");

    /* Update existing id moves point far away */
    GEO_CHECK(isurus_geo_index_add(&idx, 20, 18.7883, 98.9853) == ISURUS_GEO_OK, "update id 20");
    GEO_CHECK(isurus_geo_index_count(&idx) == 5, "update preserves count");
    n = isurus_geo_index_radius_search(&idx, 13.7563, 100.5018, 5000.0, res, 16);
    GEO_CHECK(n == 3 && res[0].id == 10 && res[1].id == 30 && res[2].id == 40, "moved point excluded from radius");

    /* Remove */
    GEO_CHECK(isurus_geo_index_remove(&idx, 30) == ISURUS_GEO_OK, "remove id 30");
    GEO_CHECK(isurus_geo_index_remove(&idx, 30) == ISURUS_GEO_ERR_NOTFOUND, "double remove returns NOTFOUND");
    GEO_CHECK(isurus_geo_index_remove(&idx, 9999) == ISURUS_GEO_ERR_NOTFOUND, "remove missing returns NOTFOUND");
    GEO_CHECK(isurus_geo_index_count(&idx) == 4, "count == 4 after remove");
    n = isurus_geo_index_radius_search(&idx, 13.7563, 100.5018, 5000.0, res, 16);
    GEO_CHECK(n == 2 && res[0].id == 10 && res[1].id == 40, "removed point excluded");

    /* Growth & rehashing test */
    for (i = 0; i < 80; i++) {
        double lat = 13.75 + (double)(i % 10) * 0.001;
        double lon = 100.50 + (double)(i / 10) * 0.001;
        GEO_CHECK(isurus_geo_index_add(&idx, (uint64_t)(1000 + i), lat, lon) == ISURUS_GEO_OK, "bulk add");
    }
    GEO_CHECK(isurus_geo_index_count(&idx) == 84, "count == 84 after bulk add");
    n = isurus_geo_index_radius_search(&idx, 13.7563, 100.5018, 2000.0, res, 10);
    GEO_CHECK(n == 10, "bulk radius search returns top 10");
    for (i = 1; i < n; i++) {
        GEO_CHECK(res[i - 1].distance_m < res[i].distance_m ||
                  (res[i - 1].distance_m == res[i].distance_m && res[i - 1].id < res[i].id),
                  "results strictly sorted by (distance_m asc, id asc)");
    }

    isurus_geo_index_free(&idx);
}

int main(void) {
    test_math_accuracy();
    test_geohash_vectors_and_roundtrip();
    test_geohash_neighbors();
    test_haversine_distances();
    test_geo_index();
    printf("test_geo: ALL %d checks PASSED\n", g_checks);
    return 0;
}
