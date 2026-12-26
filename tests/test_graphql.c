#include "isurus_rt.h"
#include "isurus_graphql.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_passed++; \
    printf("  [PASS] %s\n", #fn); \
} while (0)

static void test_co_include_with_rt(void) {
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_stats st;
    isurus_gql_error err;
    int rc = isurus_gql_validate_cstr("{ ping }", &p, &st, &err);
    assert(rc == ISURUS_GQL_OK);
    assert(st.operation_count == 1U);
    assert(st.query_count == 1U);
    assert(st.field_count == 1U);
    assert(st.max_depth == 1U);
    /* Verify isurus_rt.h symbol is live and usable alongside isurus_graphql.h */
    assert(isurus_str_len("ok") == 2);
}

static void test_lexer_tokens_and_positions(void) {
    const char *src =
        "# header comment\n"
        "query,Q($id: ID! = \"a\\nb\\u0041\"), @dir(n: -42, f: 3.14e-2, b: true, z: false, nil: null) {\n"
        "  ...on T { id }\n"
        "}\n";
    isurus_gql_lexer lex;
    isurus_gql_error err;
    isurus_gql_token tok;

    memset(&err, 0, sizeof(err));
    isurus_gql_lexer_init(&lex, src, strlen(src), &err);

    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_NAME && isurus_gql_tok_eq(&tok, "query"));
    assert(tok.line == 2U && tok.col == 1U);

    tok = isurus_gql_lexer_next(&lex); /* comma skipped */
    assert(tok.kind == ISURUS_GQL_TOK_NAME && isurus_gql_tok_eq(&tok, "Q"));
    assert(tok.line == 2U && tok.col == 7U);

    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_LPAREN);
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_DOLLAR);
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_NAME && isurus_gql_tok_eq(&tok, "id"));
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_COLON);
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_NAME && isurus_gql_tok_eq(&tok, "ID"));
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_BANG);
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_EQUALS);
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_STRING);
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_RPAREN);

    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_AT);
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_NAME && isurus_gql_tok_eq(&tok, "dir"));
    tok = isurus_gql_lexer_next(&lex);
    assert(tok.kind == ISURUS_GQL_TOK_LPAREN);

    tok = isurus_gql_lexer_next(&lex); /* n */
    tok = isurus_gql_lexer_next(&lex); /* : */
    tok = isurus_gql_lexer_next(&lex); /* -42 */
    assert(tok.kind == ISURUS_GQL_TOK_INT && isurus_gql_tok_eq(&tok, "-42"));

    tok = isurus_gql_lexer_next(&lex); /* f */
    tok = isurus_gql_lexer_next(&lex); /* : */
    tok = isurus_gql_lexer_next(&lex); /* 3.14e-2 */
    assert(tok.kind == ISURUS_GQL_TOK_FLOAT &&
           isurus_gql_tok_eq(&tok, "3.14e-2"));

    tok = isurus_gql_lexer_next(&lex); /* b */
    tok = isurus_gql_lexer_next(&lex); /* : */
    tok = isurus_gql_lexer_next(&lex); /* true */
    assert(tok.kind == ISURUS_GQL_TOK_TRUE);

    tok = isurus_gql_lexer_next(&lex); /* z */
    tok = isurus_gql_lexer_next(&lex); /* : */
    tok = isurus_gql_lexer_next(&lex); /* false */
    assert(tok.kind == ISURUS_GQL_TOK_FALSE);

    tok = isurus_gql_lexer_next(&lex); /* nil */
    tok = isurus_gql_lexer_next(&lex); /* : */
    tok = isurus_gql_lexer_next(&lex); /* null */
    assert(tok.kind == ISURUS_GQL_TOK_NULL);

    tok = isurus_gql_lexer_next(&lex); /* ) */
    assert(tok.kind == ISURUS_GQL_TOK_RPAREN);
    tok = isurus_gql_lexer_next(&lex); /* { */
    assert(tok.kind == ISURUS_GQL_TOK_LBRACE);

    tok = isurus_gql_lexer_next(&lex); /* ... */
    assert(tok.kind == ISURUS_GQL_TOK_SPREAD);
    assert(tok.line == 3U && tok.col == 3U);

    tok = isurus_gql_lexer_next(&lex); /* on */
    assert(tok.kind == ISURUS_GQL_TOK_NAME && isurus_gql_tok_eq(&tok, "on"));
    tok = isurus_gql_lexer_next(&lex); /* T */
    tok = isurus_gql_lexer_next(&lex); /* { */
    tok = isurus_gql_lexer_next(&lex); /* id */
    tok = isurus_gql_lexer_next(&lex); /* } */
    tok = isurus_gql_lexer_next(&lex); /* } */
    tok = isurus_gql_lexer_next(&lex); /* EOF */
    assert(tok.kind == ISURUS_GQL_TOK_EOF);
}

static void test_valid_query_vars_fragments_and_directives(void) {
    const char *q =
        "# Fetch user with fragment & inline fragment\n"
        "query GetUser($id: ID!, $withPosts: Boolean = true, $tags: [String!]!) {\n"
        "  me: user(id: $id, filter: { tags: $tags, active: true }) {\n"
        "    id,\n"
        "    ...UserFields\n"
        "    posts @include(if: $withPosts) {\n"
        "      title\n"
        "      ... on Article {\n"
        "        body\n"
        "        meta { words }\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
        "fragment UserFields on User {\n"
        "  name\n"
        "  email\n"
        "}\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_stats st;
    isurus_gql_error err;
    int rc = isurus_gql_validate_cstr(q, &p, &st, &err);
    assert(rc == ISURUS_GQL_OK);
    assert(st.operation_count == 1U);
    assert(st.query_count == 1U);
    assert(st.mutation_count == 0U);
    assert(st.fragment_count == 1U);
    assert(st.alias_count == 1U);
    assert(st.has_variables);
    assert(!st.has_introspection);
    assert(st.max_depth == 4U);
    assert(st.field_count == 9U);
    assert(st.complexity > st.field_count);
}

static void test_valid_mutation_and_subscription(void) {
    const char *doc =
        "mutation UpdateUser($id: ID!, $bio: String) {\n"
        "  updateUser(id: $id, input: { bio: \"\"\"multi\nline\nbio\"\"\" }) {\n"
        "    id\n"
        "    bio\n"
        "  }\n"
        "}\n"
        "subscription OnPost($channel: String!) {\n"
        "  postCreated(channel: $channel) { id title }\n"
        "}\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_stats st;
    isurus_gql_error err;
    int rc = isurus_gql_validate_cstr(doc, &p, &st, &err);
    assert(rc == ISURUS_GQL_OK);
    assert(st.operation_count == 2U);
    assert(st.mutation_count == 1U);
    assert(st.subscription_count == 1U);
    assert(st.query_count == 0U);
    assert(st.field_count == 6U);
    assert(st.has_variables);
}

static void test_shorthand_query(void) {
    const char *q = "{ hero { id, name, friends { name } } }";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_stats st;
    isurus_gql_error err;
    int rc = isurus_gql_validate_cstr(q, &p, &st, &err);
    assert(rc == ISURUS_GQL_OK);
    assert(st.operation_count == 1U);
    assert(st.query_count == 1U);
    assert(st.max_depth == 3U);
    assert(st.field_count == 5U);
    assert(st.alias_count == 0U);
}

static void test_deep_nesting_dos_rejected(void) {
    const char *deep =
        "query Deep {\n"
        "  a { b { c { d { e { f { id } } } } } }\n"
        "}\n";
    const char *frag_deep =
        "query Q { a { b { ...F1 } } }\n"
        "fragment F1 on T { c { d { id } } }\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_error err;
    int rc;

    p.max_depth = 5U;
    rc = isurus_gql_validate_cstr(deep, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_MAX_DEPTH);
    assert(err.code == ISURUS_GQL_ERR_MAX_DEPTH);
    assert(err.line == 2U);

    /* Expanded depth = 2 (a.b) + 3 (c.d.id) = 5; should pass at 5, fail at 4. */
    p.max_depth = 5U;
    assert(isurus_gql_validate_cstr(frag_deep, &p, NULL, &err) == ISURUS_GQL_OK);

    p.max_depth = 4U;
    rc = isurus_gql_validate_cstr(frag_deep, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_MAX_DEPTH);
    assert(err.code == ISURUS_GQL_ERR_MAX_DEPTH);
}

static void test_alias_bomb_rejected(void) {
    const char *bomb =
        "query AliasBomb {\n"
        "  a1: user { id }\n"
        "  a2: user { id }\n"
        "  a3: user { id }\n"
        "  a4: user { id }\n"
        "  a5: user { id }\n"
        "}\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_error err;
    int rc;

    p.max_aliases = 4U;
    rc = isurus_gql_validate_cstr(bomb, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_MAX_ALIASES);
    assert(err.code == ISURUS_GQL_ERR_MAX_ALIASES);
    assert(err.line == 6U && err.col == 3U);

    p.max_aliases = 5U;
    rc = isurus_gql_validate_cstr(bomb, &p, NULL, &err);
    assert(rc == ISURUS_GQL_OK);
}

static void test_fields_and_complexity_limits(void) {
    const char *q =
        "query Big {\n"
        "  u { a b c { d e f } }\n"
        "}\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_stats st;
    isurus_gql_error err;

    assert(isurus_gql_validate_cstr(q, &p, &st, &err) == ISURUS_GQL_OK);
    assert(st.field_count == 7U);

    p.max_fields = 6U;
    assert(isurus_gql_validate_cstr(q, &p, NULL, &err) ==
           ISURUS_GQL_ERR_MAX_FIELDS);

    p.max_fields = 50U;
    p.max_complexity = st.complexity - 1U;
    assert(isurus_gql_validate_cstr(q, &p, NULL, &err) ==
           ISURUS_GQL_ERR_MAX_COMPLEXITY);
}

static void test_introspection_blocking(void) {
    const char *schema_q =
        "query Intro {\n"
        "  s: __schema { types { name } }\n"
        "}\n";
    const char *type_q =
        "query T {\n"
        "  __type(name: \"User\") { name }\n"
        "}\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_stats st;
    isurus_gql_error err;

    /* Default policy disables introspection */
    assert(!p.allow_introspection);
    assert(isurus_gql_validate_cstr(schema_q, &p, NULL, &err) ==
           ISURUS_GQL_ERR_INTROSPECTION);
    assert(err.line == 2U && err.col == 6U);

    assert(isurus_gql_validate_cstr(type_q, &p, NULL, &err) ==
           ISURUS_GQL_ERR_INTROSPECTION);
    assert(err.line == 2U && err.col == 3U);

    /* Explicitly allowed */
    p.allow_introspection = true;
    assert(isurus_gql_validate_cstr(schema_q, &p, &st, &err) == ISURUS_GQL_OK);
    assert(st.has_introspection);
    assert(isurus_gql_validate_cstr(type_q, &p, &st, &err) == ISURUS_GQL_OK);
    assert(st.has_introspection);
}

static void test_fragment_cycle_rejected(void) {
    const char *self_cycle =
        "query Q { ...A }\n"
        "fragment A on T { id ...A }\n";
    const char *indirect_cycle =
        "query Q { ...A }\n"
        "fragment A on T { ...B }\n"
        "fragment B on T { ...C }\n"
        "fragment C on T { ...A }\n";
    const char *unknown_frag =
        "query Q { ...Missing }\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_error err;
    int rc;

    rc = isurus_gql_validate_cstr(self_cycle, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_FRAGMENT_CYCLE);
    assert(err.line == 2U);

    rc = isurus_gql_validate_cstr(indirect_cycle, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_FRAGMENT_CYCLE);
    assert(err.line == 4U);

    rc = isurus_gql_validate_cstr(unknown_frag, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_UNKNOWN_FRAGMENT);
    assert(err.line == 1U && err.col == 11U);
}

static void test_syntax_and_lex_error_line_col(void) {
    const char *bad_syntax =
        "query Bad {\n"
        "  user(\n"
        "    id: \n"
        "  ) { id }\n"
        "}\n";
    const char *bad_char =
        "query BadChar {\r\n"
        "  user { id ~ }\r\n"
        "}\r\n";
    const char *bad_str =
        "query BadStr {\n"
        "  user(name: \"unterminated\n"
        "  ) { id }\n"
        "}\n";
    isurus_gql_policy p = isurus_gql_default_policy();
    isurus_gql_error err;
    int rc;

    rc = isurus_gql_validate_cstr(bad_syntax, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_SYNTAX);
    assert(err.line == 4U && err.col == 3U);

    rc = isurus_gql_validate_cstr(bad_char, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_LEX);
    assert(err.line == 2U && err.col == 13U);

    rc = isurus_gql_validate_cstr(bad_str, &p, NULL, &err);
    assert(rc == ISURUS_GQL_ERR_LEX);
    assert(err.line == 2U);
}

int main(void) {
    printf("Running isurus_graphql.h tests...\n");
    RUN_TEST(test_co_include_with_rt);
    RUN_TEST(test_lexer_tokens_and_positions);
    RUN_TEST(test_valid_query_vars_fragments_and_directives);
    RUN_TEST(test_valid_mutation_and_subscription);
    RUN_TEST(test_shorthand_query);
    RUN_TEST(test_deep_nesting_dos_rejected);
    RUN_TEST(test_alias_bomb_rejected);
    RUN_TEST(test_fields_and_complexity_limits);
    RUN_TEST(test_introspection_blocking);
    RUN_TEST(test_fragment_cycle_rejected);
    RUN_TEST(test_syntax_and_lex_error_line_col);
    printf("All %d isurus_graphql tests passed.\n", g_tests_passed);
    return 0;
}
