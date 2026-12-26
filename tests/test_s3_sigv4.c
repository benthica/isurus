#include "isurus_rt.h"
#include "isurus_s3_sigv4.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_sha256_and_hmac_vectors(void) {
    char hex[ISURUS_SIGV4_SHA256_HEX_LEN];
    uint8_t mac[ISURUS_SIGV4_SHA256_LEN];
    uint8_t key[20];
    uint8_t secret[32];

    /* FIPS 180-4 empty string */
    isurus_sigv4_sha256_hex((const uint8_t *)"", 0, hex);
    assert(strcmp(hex, ISURUS_SIGV4_EMPTY_SHA256_HEX) == 0);

    /* FIPS 180-4 "abc" */
    isurus_sigv4_sha256_hex((const uint8_t *)"abc", 3, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* RFC 4231 Test Case 1: key = 0x0b * 20, data = "Hi There" */
    memset(key, 0x0b, sizeof(key));
    isurus_sigv4_hmac_sha256(key, sizeof(key), (const uint8_t *)"Hi There", 8, mac);
    isurus_sigv4_hex_encode(mac, ISURUS_SIGV4_SHA256_LEN, hex);
    assert(strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0);

    /* Secure zeroize */
    memset(secret, 0xA5, sizeof(secret));
    isurus_sigv4_zeroize(secret, sizeof(secret));
    for (size_t i = 0; i < sizeof(secret); i++) {
        assert(secret[i] == 0);
    }
    printf("PASS: sha256_and_hmac_vectors\n");
}

static void test_uri_encoding(void) {
    char out[256];
    size_t len = 0;
    isurus_sigv4_err_t err;

    /* Path preserves '/' and unreserved chars */
    const char *path = "/dir/my file+1~test_a-b.txt";
    err = isurus_sigv4_encode_uri_path(path, strlen(path), out, sizeof(out), &len);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(out, "/dir/my%20file%2B1~test_a-b.txt") == 0);
    assert(len == strlen(out));

    /* Query param encodes '/' as '%2F' */
    const char *qval = "photos/2026/a b+c";
    err = isurus_sigv4_encode_query_param(qval, strlen(qval), out, sizeof(out), &len);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(out, "photos%2F2026%2Fa%20b%2Bc") == 0);

    /* Buffer too small */
    err = isurus_sigv4_encode_query_param(qval, strlen(qval), out, 5, &len);
    assert(err == ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL);
    printf("PASS: uri_encoding\n");
}

static void test_canonical_query_and_headers(void) {
    char out[512];
    char canon_h[512];
    char signed_h[256];
    size_t len = 0, clen = 0, slen = 0;
    isurus_sigv4_err_t err;

    isurus_sigv4_kv_t qparams[] = {
        { "prefix", "photos/2026/" },
        { "b", "2" },
        { "b", "1" },
        { "list-type", "2" },
        { "delimiter", "/" }
    };
    err = isurus_sigv4_canonical_query_string(qparams, 5, out, sizeof(out), &len);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(out, "b=1&b=2&delimiter=%2F&list-type=2&prefix=photos%2F2026%2F") == 0);

    /* Mixed case, leading/trailing whitespace, internal multi-space/tabs, duplicates */
    isurus_sigv4_kv_t headers[] = {
        { "X-Amz-Date", "  20130524T000000Z  " },
        { "HOST", "examplebucket.s3.amazonaws.com" },
        { "X-Custom", "  foo    bar\t\tbaz  " },
        { "x-custom", "second" }
    };
    err = isurus_sigv4_canonical_headers(
        headers, 4, canon_h, sizeof(canon_h), &clen, signed_h, sizeof(signed_h), &slen);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(signed_h, "host;x-amz-date;x-custom") == 0);
    assert(strcmp(canon_h,
                  "host:examplebucket.s3.amazonaws.com\n"
                  "x-amz-date:20130524T000000Z\n"
                  "x-custom:foo bar baz,second\n") == 0);

    /* Buffer too small */
    err = isurus_sigv4_canonical_headers(
        headers, 4, canon_h, 10, &clen, signed_h, sizeof(signed_h), &slen);
    assert(err == ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL);
    printf("PASS: canonical_query_and_headers\n");
}

static void test_aws_vector_get_object(void) {
    isurus_sigv4_kv_t headers[] = {
        { "Range", "bytes=0-9" },
        { "Host", "examplebucket.s3.amazonaws.com" },
        { "x-amz-date", "20130524T000000Z" },
        { "x-amz-content-sha256", ISURUS_SIGV4_EMPTY_SHA256_HEX }
    };
    isurus_sigv4_request_t req;
    char auth[512];
    size_t auth_len = 0;
    char sig_hex[ISURUS_SIGV4_SHA256_HEX_LEN];
    isurus_sigv4_err_t err;

    memset(&req, 0, sizeof(req));
    req.method = "GET";
    req.uri_path = "/test.txt";
    req.headers = headers;
    req.header_count = 4;
    req.payload_hash_hex = ISURUS_SIGV4_EMPTY_SHA256_HEX;
    req.access_key = "AKIAIOSFODNN7EXAMPLE";
    req.secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    req.region = "us-east-1";
    req.service = "s3";
    req.amz_date = "20130524T000000Z";

    err = isurus_sigv4_sign_request(&req, auth, sizeof(auth), &auth_len, sig_hex);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(sig_hex, "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") == 0);
    assert(strcmp(auth,
                  "AWS4-HMAC-SHA256 "
                  "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
                  "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
                  "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") == 0);
    assert(auth_len == strlen(auth));

    /* Buffer too small */
    err = isurus_sigv4_sign_request(&req, auth, 32, &auth_len, sig_hex);
    assert(err == ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL);
    printf("PASS: aws_vector_get_object (sig=%s)\n", sig_hex);
}

static void test_aws_vector_list_objects(void) {
    /* Official AWS S3 GET Bucket (List Objects) */
    isurus_sigv4_kv_t q1[] = {
        { "prefix", "J" },
        { "max-keys", "2" }
    };
    isurus_sigv4_kv_t headers[] = {
        { "Host", "examplebucket.s3.amazonaws.com" },
        { "x-amz-content-sha256", ISURUS_SIGV4_EMPTY_SHA256_HEX },
        { "x-amz-date", "20130524T000000Z" }
    };
    isurus_sigv4_request_t req;
    char auth[512];
    size_t auth_len = 0;
    char sig_hex[ISURUS_SIGV4_SHA256_HEX_LEN];
    isurus_sigv4_err_t err;

    memset(&req, 0, sizeof(req));
    req.method = "GET";
    req.uri_path = "/";
    req.query = q1;
    req.query_count = 2;
    req.headers = headers;
    req.header_count = 3;
    req.access_key = "AKIAIOSFODNN7EXAMPLE";
    req.secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    req.region = "us-east-1";
    req.service = "s3";
    req.amz_date = "20130524T000000Z";

    err = isurus_sigv4_sign_request(&req, auth, sizeof(auth), &auth_len, sig_hex);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(sig_hex, "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7") == 0);

    /* ListObjectsV2 (list-type=2) with out-of-order query params */
    isurus_sigv4_kv_t q2[] = {
        { "prefix", "photos/2026/" },
        { "list-type", "2" },
        { "delimiter", "/" }
    };
    req.query = q2;
    req.query_count = 3;
    err = isurus_sigv4_sign_request(&req, auth, sizeof(auth), &auth_len, sig_hex);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(sig_hex, "edee3ccf2bdc99e77bbe73ff882f62c96d02e9a395b45a984c503272f66b8a74") == 0);
    printf("PASS: aws_vector_list_objects (list-v2 sig=%s)\n", sig_hex);
}

static void test_presigned_urls(void) {
    isurus_sigv4_presign_t p;
    char url[1024];
    size_t url_len = 0;
    char sig_hex[ISURUS_SIGV4_SHA256_HEX_LEN];
    isurus_sigv4_err_t err;

    /* Official AWS S3 Presigned GET /test.txt */
    memset(&p, 0, sizeof(p));
    p.host = "examplebucket.s3.amazonaws.com";
    p.uri_path = "/test.txt";
    p.access_key = "AKIAIOSFODNN7EXAMPLE";
    p.secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    p.region = "us-east-1";
    p.amz_date = "20130524T000000Z";
    p.expires_seconds = 86400;

    err = isurus_sigv4_presign_url(&p, url, sizeof(url), &url_len, sig_hex);
    assert(err == ISURUS_SIGV4_OK);
    assert(strcmp(sig_hex, "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404") == 0);
    assert(strstr(url, "https://examplebucket.s3.amazonaws.com/test.txt?") == url);
    assert(strstr(url, "X-Amz-Algorithm=AWS4-HMAC-SHA256") != NULL);
    assert(strstr(url, "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request") != NULL);
    assert(strstr(url, "X-Amz-Date=20130524T000000Z") != NULL);
    assert(strstr(url, "X-Amz-Expires=86400") != NULL);
    assert(strstr(url, "X-Amz-SignedHeaders=host") != NULL);
    assert(strstr(url, "X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404") != NULL);
    assert(url_len == strlen(url));

    /* Cloudflare R2 / MinIO style presigned PUT URL with security token */
    p.scheme = "http";
    p.host = "localhost:9000";
    p.method = "PUT";
    p.uri_path = "/my-bucket/hello world.bin";
    p.region = "auto";
    p.security_token = "tok/123+456";
    p.expires_seconds = 3600;
    err = isurus_sigv4_presign_url(&p, url, sizeof(url), &url_len, sig_hex);
    assert(err == ISURUS_SIGV4_OK);
    assert(strstr(url, "http://localhost:9000/my-bucket/hello%20world.bin?") == url);
    assert(strstr(url, "X-Amz-Security-Token=tok%2F123%2B456") != NULL);
    assert(strlen(sig_hex) == 64);

    /* Error checks */
    err = isurus_sigv4_presign_url(&p, url, 16, &url_len, sig_hex);
    assert(err == ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL);
    p.expires_seconds = 0;
    err = isurus_sigv4_presign_url(&p, url, sizeof(url), &url_len, sig_hex);
    assert(err == ISURUS_SIGV4_ERR_INVALID_EXPIRES);
    p.expires_seconds = ISURUS_SIGV4_MAX_EXPIRES + 1;
    err = isurus_sigv4_presign_url(&p, url, sizeof(url), &url_len, sig_hex);
    assert(err == ISURUS_SIGV4_ERR_INVALID_EXPIRES);
    p.expires_seconds = 60;
    p.amz_date = "2013-05-24";
    err = isurus_sigv4_presign_url(&p, url, sizeof(url), &url_len, sig_hex);
    assert(err == ISURUS_SIGV4_ERR_INVALID_DATE);
    printf("PASS: presigned_urls (s3 sig=%s)\n", "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404");
}

int main(void) {
    test_sha256_and_hmac_vectors();
    test_uri_encoding();
    test_canonical_query_and_headers();
    test_aws_vector_get_object();
    test_aws_vector_list_objects();
    test_presigned_urls();
    printf("ALL S3 SIGV4 TESTS PASSED\n");
    return 0;
}
