mod test_graphql_guard

import lib

pub fn test_valid_query_metrics_and_default_policy() -> bool
    uses []
{
    let q = "query GetUser { user(id: \"42\") { id name profile { email } } }"
    let res = validate_query(q, default_policy())
    return res.ok
        && res.depth == 3
        && res.aliases == 0
        && res.fields == 5
        && is_query_safe(q, default_policy())
}

pub fn test_empty_query_and_invalid_policy() -> bool
    uses []
{
    let r_empty = validate_query("", default_policy())
    let r_bad_len = validate_query("{ id }", make_policy(0, 5, 5, 10, false))
    let r_bad_depth = validate_query("{ id }", make_policy(100, -1, 5, 10, false))
    let r_bad_alias = validate_query("{ id }", make_policy(100, 5, -1, 10, false))
    let r_bad_fields = validate_query("{ id }", make_policy(100, 5, 5, -1, false))
    return !r_empty.ok && str_eq(r_empty.err, "empty_query")
        && !r_bad_len.ok && str_eq(r_bad_len.err, "invalid_policy")
        && !r_bad_depth.ok && str_eq(r_bad_depth.err, "invalid_policy")
        && !r_bad_alias.ok && str_eq(r_bad_alias.err, "invalid_policy")
        && !r_bad_fields.ok && str_eq(r_bad_fields.err, "invalid_policy")
}

pub fn test_max_length_cap() -> bool
    uses []
{
    let q = "{ user { id name } }"
    let r_exact = validate_query(q, make_policy(str_len(q), 5, 5, 10, false))
    let r_over = validate_query(q, make_policy(str_len(q) - 1, 5, 5, 10, false))
    return r_exact.ok
        && !r_over.ok
        && str_eq(r_over.err, "query_too_long")
        && r_over.length == str_len(q)
}

pub fn test_depth_limit_and_input_object_braces() -> bool
    uses []
{
    let nested = "{ a { b { c { d } } } }"
    let r_ok = validate_query(nested, make_policy(100, 4, 5, 10, false))
    let r_fail = validate_query(nested, make_policy(100, 3, 5, 10, false))

    let with_input = "{ user(filter: { nested: { name: \"alice\" } }) { id } }"
    let r_input = validate_query(with_input, make_policy(100, 2, 0, 5, false))

    return r_ok.ok && r_ok.depth == 4
        && !r_fail.ok && str_eq(r_fail.err, "depth_exceeded") && r_fail.depth == 4
        && r_input.ok && r_input.depth == 2 && r_input.aliases == 0 && r_input.fields == 2
}

pub fn test_alias_limit_and_comment_before_colon() -> bool
    uses []
{
    let q = "{ a: user { id } b: user { id } c # note\n : user { id } }"
    let r_ok = validate_query(q, make_policy(100, 5, 3, 10, false))
    let r_fail = validate_query(q, make_policy(100, 5, 2, 10, false))
    return r_ok.ok && r_ok.aliases == 3 && r_ok.fields == 6
        && !r_fail.ok && str_eq(r_fail.err, "alias_limit_exceeded") && r_fail.aliases == 3
}

pub fn test_field_count_limit_and_spreads_directives() -> bool
    uses []
{
    let q = "{ a b @include(if: $flag) ...FragName ... on User { c d } }"
    let r_ok = validate_query(q, make_policy(100, 5, 5, 4, false))
    let r_fail = validate_query(q, make_policy(100, 5, 5, 3, false))
    return r_ok.ok && r_ok.fields == 4 && r_ok.aliases == 0
        && !r_fail.ok && str_eq(r_fail.err, "field_limit_exceeded") && r_fail.fields == 4
}

pub fn test_comments_and_strings_ignore_syntax_and_tokens() -> bool
    uses []
{
    let q = "# { { { fake: __schema\n{ a(note: \"{{{ fake: __type \\\"quote\\\"\") doc(text: \"\"\"{{{ a: __schema \\\"\"\" }\"\"\") { id } }"
    let res = validate_query(q, make_policy(512, 2, 0, 5, false))
    return res.ok
        && res.depth == 2
        && res.aliases == 0
        && res.fields == 3
        && !has_introspection(q)
}

pub fn test_unclosed_braces_parens_and_strings() -> bool
    uses []
{
    let r_unclosed_brace = validate_query("{ user { id }", default_policy())
    let r_unmatched_brace = validate_query("{ user } }", default_policy())
    let r_unclosed_input_brace = validate_query("{ user(filter: { a: 1) { id } }", default_policy())
    let r_unclosed_paren = validate_query("{ user(id: 1 { id } }", default_policy())
    let r_unmatched_paren = validate_query("{ user) { id } }", default_policy())
    let r_unclosed_str = validate_query("{ user(name: \"alice) { id } }", default_policy())
    let r_newline_str = validate_query("{ user(name: \"alice\nbob\") { id } }", default_policy())
    let r_unclosed_block = validate_query("{ user(desc: \"\"\"hello ) { id } }", default_policy())

    return !r_unclosed_brace.ok && str_eq(r_unclosed_brace.err, "unclosed_brace")
        && !r_unmatched_brace.ok && str_eq(r_unmatched_brace.err, "unmatched_brace")
        && !r_unclosed_input_brace.ok && str_eq(r_unclosed_input_brace.err, "unclosed_brace")
        && !r_unclosed_paren.ok && str_eq(r_unclosed_paren.err, "unclosed_paren")
        && !r_unmatched_paren.ok && str_eq(r_unmatched_paren.err, "unmatched_paren")
        && !r_unclosed_str.ok && str_eq(r_unclosed_str.err, "unclosed_string")
        && !r_newline_str.ok && str_eq(r_newline_str.err, "unclosed_string")
        && !r_unclosed_block.ok && str_eq(r_unclosed_block.err, "unclosed_string")
}

pub fn test_introspection_toggle_schema_and_type() -> bool
    uses []
{
    let q_schema = "{ __schema { types { name } } }"
    let q_type = "{ alias: __type(name: \"User\") { fields { name } } }"
    let q_prefix = "{ __schemaVersion }"

    let r_schema_blocked = validate_query_with_limits(q_schema, 100, 5, 5, 10, false)
    let r_schema_allowed = validate_query_with_limits(q_schema, 100, 5, 5, 10, true)
    let r_type_blocked = validate_query_with_limits(q_type, 100, 5, 5, 10, false)
    let r_type_allowed = validate_query_with_limits(q_type, 100, 5, 5, 10, true)
    let r_prefix_ok = validate_query_with_limits(q_prefix, 100, 5, 5, 10, false)

    return !r_schema_blocked.ok && str_eq(r_schema_blocked.err, "introspection_disallowed")
        && r_schema_allowed.ok
        && !r_type_blocked.ok && str_eq(r_type_blocked.err, "introspection_disallowed")
        && r_type_allowed.ok && r_type_allowed.aliases == 1
        && r_prefix_ok.ok
        && has_introspection(q_schema)
        && has_introspection(q_type)
        && !has_introspection(q_prefix)
}
