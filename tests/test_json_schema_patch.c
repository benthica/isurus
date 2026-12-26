#include "isurus_rt.h"
#include "isurus_json_schema_patch.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_tests_run = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_run++; \
    printf("[PASS] %s\n", #fn); \
} while (0)

static void test_json_dom_roundtrip_and_strictness(void) {
    const char *input =
        "{\"str\":\"hi\\n\\\"\\\\\\u0041\\uD83D\\uDE00\","
        "\"int\":42,\"neg\":-7,\"flt\":3.5,"
        "\"t\":true,\"f\":false,\"n\":null,"
        "\"arr\":[1,2,3]}";
    isurus_jsp_value_t *v = NULL;
    isurus_jsp_parse_error_t err;
    char buf[512];
    size_t out_len = 0U;
    const isurus_jsp_value_t *s;
    isurus_jsp_status_t st;

    st = isurus_jsp_parse(input, &v, &err);
    assert(st == ISURUS_JSP_OK);
    assert(v != NULL);

    s = isurus_jsp_object_get(v, "str");
    assert(s != NULL && s->type == ISURUS_JSP_STRING);
    assert(s->as.string.len == 10U); /* "hi\n\"\\A" (7) + U+1F600 UTF-8 (4)? Wait: h,i,\n,",\,A (6) + 4 = 10 */
    assert(memcmp(s->as.string.data, "hi\n\"\\A\xF0\x9F\x98\x80", 10U) == 0);

    st = isurus_jsp_serialize(v, buf, sizeof(buf), &out_len);
    assert(st == ISURUS_JSP_OK);
    assert(out_len == strlen(buf));

    /* Re-parse serialized output and confirm equality */
    {
        isurus_jsp_value_t *v2 = NULL;
        st = isurus_jsp_parse(buf, &v2, &err);
        assert(st == ISURUS_JSP_OK);
        assert(isurus_jsp_equal(v, v2));
        isurus_jsp_value_free(v2);
    }
    isurus_jsp_value_free(v);

    /* Strict grammar rejections */
    assert(isurus_jsp_parse("{\"a\":1,}", &v, &err) == ISURUS_JSP_ERR_SYNTAX);
    assert(isurus_jsp_parse("[1,2,]", &v, &err) == ISURUS_JSP_ERR_SYNTAX);
    assert(isurus_jsp_parse("01", &v, &err) == ISURUS_JSP_ERR_INVALID_NUMBER);
    assert(isurus_jsp_parse("true false", &v, &err) == ISURUS_JSP_ERR_TRAILING_DATA);
    assert(isurus_jsp_parse("\"bad\nnewline\"", &v, &err) == ISURUS_JSP_ERR_INVALID_ESCAPE);
    assert(isurus_jsp_parse("\"\\x\"", &v, &err) == ISURUS_JSP_ERR_INVALID_ESCAPE);
}

static void test_depth_limit_dos_guard(void) {
    char deep[128];
    size_t i;
    isurus_jsp_value_t *v = NULL;
    isurus_jsp_parse_error_t err;
    isurus_jsp_status_t st;

    /* Build 32 nested arrays: should succeed */
    for (i = 0U; i < 32U; i++) {
        deep[i] = '[';
    }
    for (i = 0U; i < 32U; i++) {
        deep[32U + i] = ']';
    }
    deep[64U] = '\0';
    st = isurus_jsp_parse(deep, &v, &err);
    assert(st == ISURUS_JSP_OK);
    isurus_jsp_value_free(v);

    /* Build 33 nested arrays: must fail with ISURUS_JSP_ERR_DEPTH_LIMIT */
    for (i = 0U; i < 33U; i++) {
        deep[i] = '[';
    }
    for (i = 0U; i < 33U; i++) {
        deep[33U + i] = ']';
    }
    deep[66U] = '\0';
    st = isurus_jsp_parse(deep, &v, &err);
    assert(st == ISURUS_JSP_ERR_DEPTH_LIMIT);
    assert(v == NULL);
    assert(err.code == ISURUS_JSP_ERR_DEPTH_LIMIT);
}

static void test_rfc6901_pointer(void) {
    const char *doc_json =
        "{"
        "  \"a/b\": \"slash\","
        "  \"m~n\": \"tilde\","
        "  \"~1\": \"tilde-one\","
        "  \"items\": [\"zero\", \"one\", {\"nested\": 99}]"
        "}";
    isurus_jsp_value_t *doc = NULL;
    const isurus_jsp_value_t *found = NULL;
    isurus_jsp_parse_error_t err;
    char unesc[64];
    size_t ulen = 0U;

    assert(isurus_jsp_parse(doc_json, &doc, &err) == ISURUS_JSP_OK);

    /* Direct unescape tests including ~01 -> ~1 ordering */
    assert(isurus_jsp_pointer_unescape("~01", 3U, unesc, sizeof(unesc), &ulen) == ISURUS_JSP_OK);
    assert(strcmp(unesc, "~1") == 0 && ulen == 2U);
    assert(isurus_jsp_pointer_unescape("~2", 2U, unesc, sizeof(unesc), &ulen) == ISURUS_JSP_ERR_INVALID_POINTER);
    assert(isurus_jsp_pointer_unescape("abc~", 4U, unesc, sizeof(unesc), &ulen) == ISURUS_JSP_ERR_INVALID_POINTER);

    /* Empty pointer returns root */
    assert(isurus_jsp_pointer_get(doc, "", &found) == ISURUS_JSP_OK);
    assert(found == doc);

    /* ~1 -> / */
    assert(isurus_jsp_pointer_get(doc, "/a~1b", &found) == ISURUS_JSP_OK);
    assert(found->type == ISURUS_JSP_STRING && strcmp(found->as.string.data, "slash") == 0);

    /* ~0 -> ~ */
    assert(isurus_jsp_pointer_get(doc, "/m~0n", &found) == ISURUS_JSP_OK);
    assert(found->type == ISURUS_JSP_STRING && strcmp(found->as.string.data, "tilde") == 0);

    /* ~01 -> ~1 (NOT /) */
    assert(isurus_jsp_pointer_get(doc, "/~01", &found) == ISURUS_JSP_OK);
    assert(found->type == ISURUS_JSP_STRING && strcmp(found->as.string.data, "tilde-one") == 0);

    /* Array indexing */
    assert(isurus_jsp_pointer_get(doc, "/items/0", &found) == ISURUS_JSP_OK);
    assert(strcmp(found->as.string.data, "zero") == 0);
    assert(isurus_jsp_pointer_get(doc, "/items/2/nested", &found) == ISURUS_JSP_OK);
    assert(found->type == ISURUS_JSP_NUMBER && found->as.number.int_value == 99);

    /* Rejections: missing leading slash, leading zero index, append token '-', out of bounds */
    assert(isurus_jsp_pointer_get(doc, "items/0", &found) == ISURUS_JSP_ERR_INVALID_POINTER);
    assert(isurus_jsp_pointer_get(doc, "/items/01", &found) == ISURUS_JSP_ERR_NOT_FOUND);
    assert(isurus_jsp_pointer_get(doc, "/items/-", &found) == ISURUS_JSP_ERR_NOT_FOUND);
    assert(isurus_jsp_pointer_get(doc, "/items/9", &found) == ISURUS_JSP_ERR_NOT_FOUND);

    isurus_jsp_value_free(doc);
}

static void test_rfc6902_patch_pass_and_atomic_rollback(void) {
    const char *orig_json = "{\"name\":\"alice\",\"ver\":1,\"tags\":[\"a\",\"b\"],\"old\":true}";
    const char *ok_patch_json =
        "["
        "  {\"op\":\"test\",\"path\":\"/ver\",\"value\":1.0},"
        "  {\"op\":\"replace\",\"path\":\"/name\",\"value\":\"bob\"},"
        "  {\"op\":\"add\",\"path\":\"/role\",\"value\":\"admin\"},"
        "  {\"op\":\"add\",\"path\":\"/tags/-\",\"value\":\"c\"},"
        "  {\"op\":\"add\",\"path\":\"/tags/1\",\"value\":\"x\"},"
        "  {\"op\":\"remove\",\"path\":\"/old\"},"
        "  {\"op\":\"test\",\"path\":\"/tags/1\",\"value\":\"x\"}"
        "]";
    const char *fail_patch_json =
        "["
        "  {\"op\":\"replace\",\"path\":\"/name\",\"value\":\"MUTATED\"},"
        "  {\"op\":\"add\",\"path\":\"/should_not_exist\",\"value\":123},"
        "  {\"op\":\"test\",\"path\":\"/ver\",\"value\":999}"
        "]";
    isurus_jsp_value_t *doc = NULL;
    isurus_jsp_value_t *ok_patch = NULL;
    isurus_jsp_value_t *fail_patch = NULL;
    isurus_jsp_value_t *snapshot = NULL;
    isurus_jsp_parse_error_t perr;
    isurus_jsp_patch_error_t patch_err;
    const isurus_jsp_value_t *found = NULL;
    isurus_jsp_status_t st;

    assert(isurus_jsp_parse(orig_json, &doc, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(ok_patch_json, &ok_patch, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(fail_patch_json, &fail_patch, &perr) == ISURUS_JSP_OK);

    /* Apply failing patch FIRST and verify atomic rollback */
    snapshot = isurus_jsp_clone(doc);
    st = isurus_jsp_patch_apply(&doc, fail_patch, &patch_err);
    assert(st == ISURUS_JSP_ERR_PATCH_TEST_FAILED);
    assert(patch_err.op_index == 2U);
    assert(strcmp(patch_err.path, "/ver") == 0);
    assert(isurus_jsp_equal(doc, snapshot));
    isurus_jsp_value_free(snapshot);

    /* Apply succeeding patch */
    st = isurus_jsp_patch_apply(&doc, ok_patch, &patch_err);
    assert(st == ISURUS_JSP_OK);
    assert(isurus_jsp_pointer_get(doc, "/name", &found) == ISURUS_JSP_OK && strcmp(found->as.string.data, "bob") == 0);
    assert(isurus_jsp_pointer_get(doc, "/role", &found) == ISURUS_JSP_OK && strcmp(found->as.string.data, "admin") == 0);
    assert(isurus_jsp_pointer_get(doc, "/old", &found) == ISURUS_JSP_ERR_NOT_FOUND);
    assert(isurus_jsp_pointer_get(doc, "/tags", &found) == ISURUS_JSP_OK && found->as.array.count == 4U);
    assert(strcmp(found->as.array.items[0]->as.string.data, "a") == 0);
    assert(strcmp(found->as.array.items[1]->as.string.data, "x") == 0);
    assert(strcmp(found->as.array.items[2]->as.string.data, "b") == 0);
    assert(strcmp(found->as.array.items[3]->as.string.data, "c") == 0);

    isurus_jsp_value_free(doc);
    isurus_jsp_value_free(ok_patch);
    isurus_jsp_value_free(fail_patch);
}

static void test_schema_validation_and_problem_details(void) {
    const char *schema_json =
        "{"
        "  \"type\":\"object\","
        "  \"required\":[\"username\",\"age\",\"role\",\"tags\"],"
        "  \"additionalProperties\":false,"
        "  \"properties\":{"
        "    \"username\":{\"type\":\"string\",\"minLength\":3,\"maxLength\":16},"
        "    \"age\":{\"type\":\"integer\",\"minimum\":18,\"maximum\":120},"
        "    \"role\":{\"type\":\"string\",\"enum\":[\"user\",\"admin\"]},"
        "    \"tags\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":3,\"items\":{\"type\":\"string\"}}"
        "  }"
        "}";
    const char *valid_json =
        "{\"username\":\"alice\",\"age\":30,\"role\":\"admin\",\"tags\":[\"eng\"]}";
    const char *invalid_json =
        "{\"username\":\"ab\",\"age\":150,\"role\":\"guest\",\"tags\":[],\"extra\":true}";
    isurus_jsp_value_t *schema = NULL;
    isurus_jsp_value_t *valid_doc = NULL;
    isurus_jsp_value_t *invalid_doc = NULL;
    isurus_jsp_value_t *problem_doc = NULL;
    isurus_jsp_parse_error_t perr;
    isurus_jsp_validation_t vres;
    isurus_jsp_problem_t problem;
    char pbuf[2048];
    size_t plen = 0U;
    const isurus_jsp_value_t *fld = NULL;
    isurus_jsp_status_t st;

    assert(isurus_jsp_parse(schema_json, &schema, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(valid_json, &valid_doc, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(invalid_json, &invalid_doc, &perr) == ISURUS_JSP_OK);

    /* Valid case */
    st = isurus_jsp_validate(schema, valid_doc, &vres);
    assert(st == ISURUS_JSP_OK);
    assert(vres.valid);
    assert(vres.error_count == 0U);

    /* Multi-error invalid case */
    st = isurus_jsp_validate(schema, invalid_doc, &vres);
    assert(st == ISURUS_JSP_ERR_VALIDATION_FAILED);
    assert(!vres.valid);
    /* Expect 5 errors: username minLength, age maximum, role enum, tags minItems, extra additionalProperties */
    assert(vres.error_count == 5U);

    /* Serialize RFC 9457 Problem Details */
    problem.type = "https://example.com/probs/validation-failed";
    problem.title = "Request validation failed";
    problem.status = 422;
    problem.detail = "One or more fields failed schema validation";
    problem.instance = "/api/v1/users";
    problem.validation = &vres;

    assert(strcmp(ISURUS_JSP_PROBLEM_MEDIA_TYPE, "application/problem+json") == 0);
    st = isurus_jsp_problem_serialize(&problem, pbuf, sizeof(pbuf), &plen);
    assert(st == ISURUS_JSP_OK);
    assert(plen == strlen(pbuf));

    /* Parse serialized Problem Details back as strict JSON */
    assert(isurus_jsp_parse(pbuf, &problem_doc, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_pointer_get(problem_doc, "/type", &fld) == ISURUS_JSP_OK &&
           strcmp(fld->as.string.data, problem.type) == 0);
    assert(isurus_jsp_pointer_get(problem_doc, "/title", &fld) == ISURUS_JSP_OK &&
           strcmp(fld->as.string.data, problem.title) == 0);
    assert(isurus_jsp_pointer_get(problem_doc, "/status", &fld) == ISURUS_JSP_OK &&
           fld->as.number.int_value == 422);
    assert(isurus_jsp_pointer_get(problem_doc, "/detail", &fld) == ISURUS_JSP_OK &&
           strcmp(fld->as.string.data, problem.detail) == 0);
    assert(isurus_jsp_pointer_get(problem_doc, "/instance", &fld) == ISURUS_JSP_OK &&
           strcmp(fld->as.string.data, problem.instance) == 0);
    assert(isurus_jsp_pointer_get(problem_doc, "/errors", &fld) == ISURUS_JSP_OK &&
           fld->type == ISURUS_JSP_ARRAY && fld->as.array.count == 5U);

    isurus_jsp_value_free(problem_doc);
    isurus_jsp_value_free(invalid_doc);
    isurus_jsp_value_free(valid_doc);
    isurus_jsp_value_free(schema);
}

int main(void) {
    RUN_TEST(test_json_dom_roundtrip_and_strictness);
    RUN_TEST(test_depth_limit_dos_guard);
    RUN_TEST(test_rfc6901_pointer);
    RUN_TEST(test_rfc6902_patch_pass_and_atomic_rollback);
    RUN_TEST(test_schema_validation_and_problem_details);
    printf("All %d JSON Schema/Pointer/Patch/Problem Details tests passed.\n", g_tests_run);
    return 0;
}
