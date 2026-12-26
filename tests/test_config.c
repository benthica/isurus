#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "isurus_rt.h"
#include "isurus_config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define RUN_TEST(fn)                                                              \
    do {                                                                          \
        fn();                                                                     \
        g_pass++;                                                                 \
        printf("PASS: %s\n", #fn);                                                \
    } while (0)

/* Zeroization hook state */
static int g_zeroize_calls = 0;
static int g_saw_secret_before_wipe = 0;
static int g_all_zero_after_wipe = 0;

static void test_zeroize_hook(void* ptr, size_t len) {
    const unsigned char* bytes = (const unsigned char*)ptr;
    const char* target = "super-secret-api-key-9876";
    size_t tlen = strlen(target);
    g_zeroize_calls++;
    if (len == tlen && memcmp(bytes, target, tlen) == 0) {
        g_saw_secret_before_wipe = 1;
        isurus_cfg_zeroize(ptr, len);
        int all_zero = 1;
        for (size_t i = 0; i < len; i++) {
            if (bytes[i] != 0) {
                all_zero = 0;
                break;
            }
        }
        g_all_zero_after_wipe = all_zero;
    }
}

static void test_env_parsing_valid(void) {
    isurus_cfg_t cfg;
    isurus_cfg_error_t err;
    isurus_cfg_init(&cfg);

    const char* dotenv =
        "# Leading comment\r\n"
        "\r\n"
        "PLAIN=hello world   # inline comment\r\n"
        "export EXPORTED=yes\n"
        "EMPTY=\n"
        "DQUOTE=\"line1\\nline2\\r\\n\\t\\\"quoted\\\"\\\\ # not comment\" # trailing\n"
        "SQUOTE='raw\\n#notcomment'\n"
        "SQUOTE_ESC='it\\'s\\\\ok'\n"
        "DUP=first\n"
        "DUP=second\n"
        "  INDENTED  =  trimmed  \n";

    isurus_cfg_status_t st = isurus_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err);
    CHECK(st == ISURUS_CFG_OK);

    const char* v = NULL;
    CHECK(isurus_cfg_get_str(&cfg, "PLAIN", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "hello world") == 0);

    CHECK(isurus_cfg_get_str(&cfg, "EXPORTED", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "yes") == 0);

    CHECK(isurus_cfg_get_str(&cfg, "EMPTY", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "") == 0);

    CHECK(isurus_cfg_get_str(&cfg, "DQUOTE", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "line1\nline2\r\n\t\"quoted\"\\ # not comment") == 0);

    CHECK(isurus_cfg_get_str(&cfg, "SQUOTE", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "raw\\n#notcomment") == 0);

    CHECK(isurus_cfg_get_str(&cfg, "SQUOTE_ESC", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "it's\\ok") == 0);

    CHECK(isurus_cfg_get_str(&cfg, "DUP", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "second") == 0);

    CHECK(isurus_cfg_get_str(&cfg, "INDENTED", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "trimmed") == 0);

    isurus_cfg_destroy(&cfg);
}

static void test_env_parsing_errors(void) {
    isurus_cfg_t cfg;
    isurus_cfg_error_t err;

    /* Missing '=' on line 3 */
    isurus_cfg_init(&cfg);
    const char* bad1 = "# ok\n\nNO_EQUALS\n";
    CHECK(isurus_cfg_load_env_str(&cfg, bad1, strlen(bad1), &err) == ISURUS_CFG_ERR_SYNTAX);
    CHECK(err.line == 3);
    isurus_cfg_destroy(&cfg);

    /* Unterminated double quote on line 2 */
    isurus_cfg_init(&cfg);
    const char* bad2 = "A=1\nB=\"unterminated\n";
    CHECK(isurus_cfg_load_env_str(&cfg, bad2, strlen(bad2), &err) == ISURUS_CFG_ERR_SYNTAX);
    CHECK(err.line == 2);
    isurus_cfg_destroy(&cfg);

    /* Unexpected characters after closing quote on line 2 */
    isurus_cfg_init(&cfg);
    const char* bad3 = "A=1\nB=\"ok\" garbage\n";
    CHECK(isurus_cfg_load_env_str(&cfg, bad3, strlen(bad3), &err) == ISURUS_CFG_ERR_SYNTAX);
    CHECK(err.line == 2);
    isurus_cfg_destroy(&cfg);

    /* Invalid key starting with digit on line 1 */
    isurus_cfg_init(&cfg);
    const char* bad4 = "1BAD=value\n";
    CHECK(isurus_cfg_load_env_str(&cfg, bad4, strlen(bad4), &err) == ISURUS_CFG_ERR_SYNTAX);
    CHECK(err.line == 1);
    isurus_cfg_destroy(&cfg);

    /* Unsupported escape in double quotes on line 2 */
    isurus_cfg_init(&cfg);
    const char* bad5 = "OK=1\nBAD=\"\\x41\"\n";
    CHECK(isurus_cfg_load_env_str(&cfg, bad5, strlen(bad5), &err) == ISURUS_CFG_ERR_SYNTAX);
    CHECK(err.line == 2);
    isurus_cfg_destroy(&cfg);

    /* Bare export on line 1 */
    isurus_cfg_init(&cfg);
    const char* bad6 = "export   \n";
    CHECK(isurus_cfg_load_env_str(&cfg, bad6, strlen(bad6), &err) == ISURUS_CFG_ERR_SYNTAX);
    CHECK(err.line == 1);
    isurus_cfg_destroy(&cfg);
}

static void test_env_file_loading(void) {
    const char* path = "isurus_test_config.env";
    FILE* fp = fopen(path, "wb");
    CHECK(fp != NULL);
    fputs("PORT=9090\nexport HOST=\"127.0.0.1\"\n", fp);
    fclose(fp);

    isurus_cfg_t cfg;
    isurus_cfg_error_t err;
    isurus_cfg_init(&cfg);
    CHECK(isurus_cfg_load_env_file(&cfg, path, &err) == ISURUS_CFG_OK);

    int64_t port = 0;
    const char* host = NULL;
    CHECK(isurus_cfg_get_i64(&cfg, "PORT", 1, 65535, &port) == ISURUS_CFG_OK);
    CHECK(port == 9090);
    CHECK(isurus_cfg_get_str(&cfg, "HOST", &host) == ISURUS_CFG_OK);
    CHECK(strcmp(host, "127.0.0.1") == 0);

    CHECK(isurus_cfg_load_env_file(&cfg, "does_not_exist_isurus.env", &err) == ISURUS_CFG_ERR_IO);
    remove(path);
    isurus_cfg_destroy(&cfg);
}

static void test_layered_precedence(void) {
    isurus_cfg_t cfg;
    isurus_cfg_error_t err;
    isurus_cfg_init(&cfg);

    /* defaults < .env < environment */
    CHECK(isurus_cfg_set_default(&cfg, "ONLY_DEFAULT", "def") == ISURUS_CFG_OK);
    CHECK(isurus_cfg_set_default(&cfg, "IN_FILE", "def") == ISURUS_CFG_OK);
    CHECK(isurus_cfg_set_default(&cfg, "IN_ENV", "def") == ISURUS_CFG_OK);

    const char* dotenv = "IN_FILE=from_file\nIN_ENV=from_file\n";
    CHECK(isurus_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == ISURUS_CFG_OK);

#ifndef _WIN32
    CHECK(setenv("IN_ENV", "from_env", 1) == 0);
#endif
    CHECK(isurus_cfg_load_env_var(&cfg, "IN_ENV") == ISURUS_CFG_OK);

    /* Re-applying lower-precedence layers must not clobber higher ones. */
    CHECK(isurus_cfg_set_default(&cfg, "IN_FILE", "late_def") == ISURUS_CFG_OK);
    CHECK(isurus_cfg_set_default(&cfg, "IN_ENV", "late_def") == ISURUS_CFG_OK);
    CHECK(isurus_cfg_load_env_str(&cfg, "IN_ENV=late_file\n", strlen("IN_ENV=late_file\n"), &err) == ISURUS_CFG_OK);

    const char* v = NULL;
    bool found = false;

    CHECK(isurus_cfg_get_str(&cfg, "ONLY_DEFAULT", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "def") == 0);
    CHECK(isurus_cfg_get_source(&cfg, "ONLY_DEFAULT", &found) == ISURUS_CFG_SRC_DEFAULT && found);

    CHECK(isurus_cfg_get_str(&cfg, "IN_FILE", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "from_file") == 0);
    CHECK(isurus_cfg_get_source(&cfg, "IN_FILE", &found) == ISURUS_CFG_SRC_ENV_FILE && found);

#ifndef _WIN32
    CHECK(isurus_cfg_get_str(&cfg, "IN_ENV", &v) == ISURUS_CFG_OK);
    CHECK(strcmp(v, "from_env") == 0);
    CHECK(isurus_cfg_get_source(&cfg, "IN_ENV", &found) == ISURUS_CFG_SRC_ENV_VAR && found);
    unsetenv("IN_ENV");
#endif

    isurus_cfg_destroy(&cfg);
}

static void test_typed_getters_and_durations(void) {
    isurus_cfg_t cfg;
    isurus_cfg_error_t err;
    isurus_cfg_init(&cfg);

    const char* dotenv =
        "I_OK=42\n"
        "I_NEG=-100\n"
        "I_RANGE=999\n"
        "I_BAD=42abc\n"
        "I_OVF=999999999999999999999999999\n"
        "B_T1=true\n"
        "B_T2=YES\n"
        "B_T3=1\n"
        "B_F1=false\n"
        "B_F2=No\n"
        "B_F3=0\n"
        "B_BAD=maybe\n"
        "D_MS=500ms\n"
        "D_S=30s\n"
        "D_M=5m\n"
        "D_H=2h\n"
        "D_ZERO=0ms\n"
        "D_NEG=-5s\n"
        "D_BAD=10d\n"
        "D_NOUNIT=123\n"
        "D_OVF=9999999999999999h\n";

    CHECK(isurus_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == ISURUS_CFG_OK);

    int64_t i = 0;
    CHECK(isurus_cfg_get_i64(&cfg, "I_OK", 0, 100, &i) == ISURUS_CFG_OK && i == 42);
    CHECK(isurus_cfg_get_i64(&cfg, "I_NEG", -200, 0, &i) == ISURUS_CFG_OK && i == -100);
    CHECK(isurus_cfg_get_i64(&cfg, "I_RANGE", 0, 100, &i) == ISURUS_CFG_ERR_RANGE);
    CHECK(isurus_cfg_get_i64(&cfg, "I_BAD", 0, 100, &i) == ISURUS_CFG_ERR_TYPE);
    CHECK(isurus_cfg_get_i64(&cfg, "I_OVF", INT64_MIN, INT64_MAX, &i) == ISURUS_CFG_ERR_RANGE);
    CHECK(isurus_cfg_get_i64(&cfg, "I_MISSING", 0, 100, &i) == ISURUS_CFG_ERR_MISSING);

    bool b = false;
    CHECK(isurus_cfg_get_bool(&cfg, "B_T1", &b) == ISURUS_CFG_OK && b == true);
    CHECK(isurus_cfg_get_bool(&cfg, "B_T2", &b) == ISURUS_CFG_OK && b == true);
    CHECK(isurus_cfg_get_bool(&cfg, "B_T3", &b) == ISURUS_CFG_OK && b == true);
    CHECK(isurus_cfg_get_bool(&cfg, "B_F1", &b) == ISURUS_CFG_OK && b == false);
    CHECK(isurus_cfg_get_bool(&cfg, "B_F2", &b) == ISURUS_CFG_OK && b == false);
    CHECK(isurus_cfg_get_bool(&cfg, "B_F3", &b) == ISURUS_CFG_OK && b == false);
    CHECK(isurus_cfg_get_bool(&cfg, "B_BAD", &b) == ISURUS_CFG_ERR_TYPE);

    int64_t ms = 0;
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_MS", &ms) == ISURUS_CFG_OK && ms == 500);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_S", &ms) == ISURUS_CFG_OK && ms == 30000);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_M", &ms) == ISURUS_CFG_OK && ms == 300000);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_H", &ms) == ISURUS_CFG_OK && ms == 7200000);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_ZERO", &ms) == ISURUS_CFG_OK && ms == 0);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_NEG", &ms) == ISURUS_CFG_ERR_TYPE);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_BAD", &ms) == ISURUS_CFG_ERR_TYPE);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_NOUNIT", &ms) == ISURUS_CFG_ERR_TYPE);
    CHECK(isurus_cfg_get_duration_ms(&cfg, "D_OVF", &ms) == ISURUS_CFG_ERR_RANGE);

    isurus_cfg_destroy(&cfg);
}

static void test_schema_validation_no_secret_leak(void) {
    isurus_cfg_t cfg;
    isurus_cfg_error_t err;
    isurus_cfg_diags_t diags;
    isurus_cfg_init(&cfg);
    isurus_cfg_diags_init(&diags);

    const char* secret_val = "TOP_SECRET_VALUE_SHOULD_NEVER_LEAK";
    const char* dotenv =
        "APP_PORT=70000\n"
        "DEBUG=not_a_bool\n"
        "TIMEOUT=10w\n"
        "API_TOKEN=TOP_SECRET_VALUE_SHOULD_NEVER_LEAK\n"
        "SECRET_NUM=TOP_SECRET_VALUE_SHOULD_NEVER_LEAK\n";
    CHECK(isurus_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == ISURUS_CFG_OK);

    const isurus_cfg_schema_field_t schema[] = {
        { "APP_PORT",   ISURUS_CFG_TYPE_I64,         true,  false, true, 1, 65535 },
        { "DEBUG",      ISURUS_CFG_TYPE_BOOL,        true,  false, false, 0, 0 },
        { "TIMEOUT",    ISURUS_CFG_TYPE_DURATION_MS, true,  false, false, 0, 0 },
        { "REQUIRED_X", ISURUS_CFG_TYPE_STR,         true,  false, false, 0, 0 },
        { "OPTIONAL_Y", ISURUS_CFG_TYPE_STR,         false, false, false, 0, 0 },
        { "API_TOKEN",  ISURUS_CFG_TYPE_STR,         true,  true,  false, 0, 0 },
        { "SECRET_NUM", ISURUS_CFG_TYPE_I64,         true,  true,  false, 0, 0 }
    };

    isurus_cfg_status_t st = isurus_cfg_validate(&cfg, schema, sizeof(schema) / sizeof(schema[0]), &diags);
    CHECK(st != ISURUS_CFG_OK);
    CHECK(diags.count == 5); /* APP_PORT, DEBUG, TIMEOUT, REQUIRED_X, SECRET_NUM */

    for (size_t i = 0; i < diags.count; i++) {
        CHECK(strstr(diags.items[i].message, secret_val) == NULL);
    }

    char dump[1024];
    size_t written = 0;
    CHECK(isurus_cfg_dump_redacted(&cfg, dump, sizeof(dump), &written) == ISURUS_CFG_OK);
    CHECK(strstr(dump, secret_val) == NULL);
    CHECK(strstr(dump, "API_TOKEN=[REDACTED]\n") != NULL);
    CHECK(strstr(dump, "SECRET_NUM=[REDACTED]\n") != NULL);
    CHECK(strstr(dump, "APP_PORT=70000\n") != NULL);

    isurus_cfg_diags_destroy(&diags);
    isurus_cfg_destroy(&cfg);
}

static void test_secret_redaction_and_zeroization(void) {
    isurus_cfg_t cfg;
    isurus_cfg_error_t err;
    isurus_cfg_init(&cfg);
    cfg.on_zeroize = test_zeroize_hook;
    g_zeroize_calls = 0;
    g_saw_secret_before_wipe = 0;
    g_all_zero_after_wipe = 0;

    CHECK(isurus_cfg_mark_secret(&cfg, "API_KEY") == ISURUS_CFG_OK);
    CHECK(isurus_cfg_set_default(&cfg, "SERVICE", "isurus-api") == ISURUS_CFG_OK);
    const char* dotenv = "API_KEY=super-secret-api-key-9876\n";
    CHECK(isurus_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == ISURUS_CFG_OK);

    char dump[512];
    size_t written = 0;
    CHECK(isurus_cfg_dump_redacted(&cfg, dump, sizeof(dump), &written) == ISURUS_CFG_OK);
    CHECK(strstr(dump, "SERVICE=isurus-api\n") != NULL);
    CHECK(strstr(dump, "API_KEY=[REDACTED]\n") != NULL);
    CHECK(strstr(dump, "super-secret-api-key-9876") == NULL);

    isurus_cfg_destroy(&cfg);
    CHECK(g_zeroize_calls >= 1);
    CHECK(g_saw_secret_before_wipe == 1);
    CHECK(g_all_zero_after_wipe == 1);
}

static void test_co_inclusion_with_isurus_rt(void) {
    isurus_cfg_t cfg;
    isurus_cfg_init(&cfg);
    CHECK(isurus_cfg_set_default(&cfg, "APP", "co-include-ok") == ISURUS_CFG_OK);
    const char* app = NULL;
    CHECK(isurus_cfg_get_str(&cfg, "APP", &app) == ISURUS_CFG_OK);
    CHECK(isurus_str_eq(app, "co-include-ok"));
    isurus_cfg_destroy(&cfg);
}

int main(void) {
    RUN_TEST(test_env_parsing_valid);
    RUN_TEST(test_env_parsing_errors);
    RUN_TEST(test_env_file_loading);
    RUN_TEST(test_layered_precedence);
    RUN_TEST(test_typed_getters_and_durations);
    RUN_TEST(test_schema_validation_no_secret_leak);
    RUN_TEST(test_secret_redaction_and_zeroization);
    RUN_TEST(test_co_inclusion_with_isurus_rt);
    printf("ALL %d TESTS PASSED\n", g_pass);
    return 0;
}
