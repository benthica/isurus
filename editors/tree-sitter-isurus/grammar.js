/**
 * @file Isurus grammar for tree-sitter
 * @license MIT
 *
 * Grounded strictly in Isurus's actual lexer/parser (`src/lexer.rs`, `src/parser.rs`)
 * and language specification (`SPEC.md`).
 */

/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

const PREC = {
  OR: 1,
  AND: 2,
  BIT_OR: 3,
  BIT_XOR: 4,
  BIT_AND: 5,
  EQUALITY: 6,
  COMPARE: 7,
  SHIFT: 8,
  ADD: 9,
  MUL: 10,
  UNARY: 11,
  POSTFIX: 12,
};

const commaSep = (rule) => optional(commaSep1(rule));
const commaSep1 = (rule) => seq(rule, repeat(seq(',', rule)), optional(','));

module.exports = grammar({
  name: 'isurus',

  extras: ($) => [
    /\s/,
    $.line_comment,
  ],

  word: ($) => $.identifier,

  conflicts: ($) => [
    [$.match_statement, $.match_expression],
    [$.enum_literal, $.field_expression],
    [$.type_arguments, $.index_expression],
  ],

  rules: {
    source_file: ($) => seq(
      $.module_declaration,
      repeat($.import_declaration),
      repeat($._top_level_item),
    ),

    // Comments (src/lexer.rs: line comments only)
    line_comment: ($) => token(seq('//', /.*/)),

    // Module header
    module_declaration: ($) => seq(
      'mod',
      field('name', $.identifier),
    ),

    import_declaration: ($) => seq(
      'import',
      field('name', $.identifier),
    ),

    // Attributes (src/parser.rs: parse_no_heap_attrs, #[derive(...)], #[repr(C)], #[link(...)], #[link_name = "..."])
    attribute_arg: ($) => choice(
      seq(field('key', $.identifier), '=', field('value', choice($.string_literal, $.identifier))),
      $.string_literal,
      $.identifier,
    ),

    attribute: ($) => choice(
      seq(
        '#', '[',
        field('name', $.identifier),
        optional(choice(
          seq('(', optional(seq($.attribute_arg, repeat(seq(',', $.attribute_arg)), optional(','))), ')'),
          seq('=', field('value', choice($.string_literal, $.identifier))),
        )),
        ']',
      ),
      seq('@', field('name', $.identifier)),
    ),

    // Top-level declarations
    _top_level_item: ($) => seq(
      repeat($.attribute),
      optional($.visibility_modifier),
      choice(
        $.struct_declaration,
        $.enum_declaration,
        $.trait_declaration,
        $.impl_declaration,
        $.function_declaration,
      ),
    ),

    visibility_modifier: (_) => 'pub',

    struct_declaration: ($) => seq(
      optional('linear'),
      'struct',
      field('name', $.identifier),
      optional($.type_parameters),
      field('body', $.struct_field_list),
    ),

    struct_field_list: ($) => seq(
      '{',
      commaSep($.struct_field),
      '}',
    ),

    struct_field: ($) => seq(
      field('name', $.identifier),
      ':',
      field('type', $._type),
    ),

    enum_declaration: ($) => seq(
      'enum',
      field('name', $.identifier),
      optional($.type_parameters),
      field('body', $.enum_variant_list),
    ),

    enum_variant_list: ($) => seq(
      '{',
      commaSep($.enum_variant),
      '}',
    ),

    enum_variant: ($) => seq(
      field('name', $.identifier),
      optional(seq('(', field('payload', $._type), ')')),
    ),

    trait_declaration: ($) => seq(
      'trait',
      field('name', $.identifier),
      '{',
      repeat(seq(repeat($.attribute), $.function_signature_or_declaration)),
      '}',
    ),

    function_signature_or_declaration: ($) => seq(
      'fn',
      field('name', $.identifier),
      optional($.type_parameters),
      field('parameters', $.parameter_list),
      optional(seq('->', field('return_type', $._type))),
      repeat($._fn_clause),
      choice(optional(';'), field('body', $.block)),
    ),

    impl_declaration: ($) => seq(
      'impl',
      field('trait', $.identifier),
      'for',
      field('type', $._type),
      '{',
      repeat(seq(repeat($.attribute), $.function_declaration)),
      '}',
    ),

    function_declaration: ($) => seq(
      optional(field('extern', 'extern')),
      'fn',
      field('name', $.identifier),
      optional($.type_parameters),
      field('parameters', $.parameter_list),
      optional(seq('->', field('return_type', $._type))),
      repeat($._fn_clause),
      choice(
        field('body', $.block),
        optional(';'),
      ),
    ),

    // Type parameters: [T, U: TraitA + TraitB]
    type_parameters: ($) => seq(
      '[',
      commaSep1($.type_parameter),
      ']',
    ),

    type_parameter: ($) => seq(
      field('name', $.identifier),
      optional(seq(':', $.trait_bound_list)),
    ),

    trait_bound_list: ($) => seq(
      $.identifier,
      repeat(seq('+', $.identifier)),
    ),

    type_arguments: ($) => seq(
      '[',
      commaSep1($._type),
      ']',
    ),

    parameter_list: ($) => seq(
      '(',
      commaSep($.parameter),
      ')',
    ),

    parameter: ($) => seq(
      field('name', $.identifier),
      ':',
      field('type', $._type),
    ),

    // Function clauses: uses [...], pre expr, post (out) => expr
    _fn_clause: ($) => choice(
      $.uses_clause,
      $.pre_clause,
      $.post_clause,
    ),

    uses_clause: ($) => seq(
      'uses',
      '[',
      commaSep($.capability),
      ']',
    ),

    capability: ($) => seq(
      field('domain', $.identifier),
      optional(seq('.', field('sub', $.identifier))),
      optional(seq('(', field('scope', $.string_literal), ')')),
    ),

    pre_clause: ($) => seq(
      'pre',
      field('condition', $._expression_no_struct),
    ),

    post_clause: ($) => seq(
      'post',
      '(',
      field('result', $.identifier),
      ')',
      '=>',
      field('condition', $._expression_no_struct),
    ),

    // Types (src/parser.rs: parse_type)
    _type: ($) => choice(
      $.primitive_type,
      $.tensor_type,
      $.bytes_type,
      $.wrapper_type,
      $.result_type,
      $.map_type,
      $.function_type,
      $.generic_type,
      $.named_type,
    ),

    primitive_type: (_) => choice(
      'i64',
      'u8',
      'byte',
      'u32',
      'u64',
      'f32',
      'f64',
      'bool',
      'str',
      'unit',
      'ptr',
    ),

    tensor_type: ($) => seq(
      'tensor',
      '[',
      field('element', $._type),
      repeat1(seq(',', field('dimension', $.integer_literal))),
      ']',
    ),

    bytes_type: ($) => seq(
      'bytes',
      '[',
      field('length', $.integer_literal),
      ']',
    ),

    wrapper_type: ($) => seq(
      field('kind', choice('secret', 'untrusted', 'canary', 'uncertain', 'opt', 'vec')),
      '[',
      field('inner', $._type),
      ']',
    ),

    result_type: ($) => seq(
      'res',
      '[',
      field('ok', $._type),
      ',',
      field('err', $._type),
      ']',
    ),

    map_type: ($) => seq(
      'map',
      '[',
      field('key', $._type),
      ',',
      field('value', $._type),
      ']',
    ),

    function_type: ($) => seq(
      'fn',
      '(',
      commaSep(seq(optional(seq($.identifier, ':')), $._type)),
      ')',
      '->',
      field('return_type', $._type),
      optional($.uses_clause),
    ),

    generic_type: ($) => seq(
      field('name', $.identifier),
      $.type_arguments,
    ),

    named_type: ($) => $.identifier,

    // Blocks & Statements
    block: ($) => seq(
      '{',
      repeat(seq($._statement, optional(';'))),
      '}',
    ),

    _statement: ($) => choice(
      $.let_statement,
      $.if_statement,
      $.while_statement,
      $.for_statement,
      $.match_statement,
      $.scope_statement,
      $.spawn_statement,
      $.return_statement,
      $.continue_statement,
      $.break_statement,
      $.assignment_statement,
      $.field_assignment_statement,
      $.expression_statement,
    ),

    let_statement: ($) => seq(
      'let',
      optional('mut'),
      field('name', $.identifier),
      optional(seq(':', field('type', $._type))),
      '=',
      field('value', $._expression),
    ),

    if_statement: ($) => seq(
      'if',
      field('condition', $._expression_no_struct),
      field('consequence', $.block),
      optional(seq(
        'else',
        field('alternative', choice($.if_statement, $.block)),
      )),
    ),

    while_statement: ($) => seq(
      'while',
      field('condition', $._expression_no_struct),
      optional(seq('invariant', field('invariant', $._expression_no_struct))),
      field('body', $.block),
    ),

    for_statement: ($) => seq(
      'for',
      field('variable', $.identifier),
      'in',
      field('iterator', $._expression_no_struct),
      optional(seq('invariant', field('invariant', $._expression_no_struct))),
      field('body', $.block),
    ),

    match_statement: ($) => seq(
      'match',
      field('value', $._expression_no_struct),
      '{',
      commaSep($.match_stmt_arm),
      '}',
    ),

    match_stmt_arm: ($) => seq(
      field('pattern', $._pattern),
      '=>',
      field('body', choice($.block, $._statement)),
    ),

    scope_statement: ($) => seq(
      'scope',
      field('body', $.block),
    ),

    spawn_statement: ($) => seq(
      'spawn',
      field('callee', $.identifier),
      field('arguments', $.argument_list),
    ),

    return_statement: ($) => prec.right(seq(
      'return',
      optional(field('value', $._expression)),
    )),

    continue_statement: (_) => 'continue',
    break_statement: (_) => 'break',

    assignment_statement: ($) => seq(
      field('target', $.identifier),
      '=',
      field('value', $._expression),
    ),

    field_assignment_statement: ($) => seq(
      field('object', $.identifier),
      repeat1(seq('.', field('field', $.identifier))),
      '=',
      field('value', $._expression),
    ),

    expression_statement: ($) => $._expression,

    // Patterns (src/parser.rs: parse_pattern)
    _pattern: ($) => choice(
      $.some_pattern,
      $.none_pattern,
      $.ok_pattern,
      $.err_pattern,
      $.int_pattern,
      $.wildcard_pattern,
      $.enum_variant_pattern,
    ),

    some_pattern: ($) => seq('Some', '(', field('binding', $._pattern_binding), ')'),
    none_pattern: (_) => 'None',
    ok_pattern: ($) => seq('Ok', '(', field('binding', $._pattern_binding), ')'),
    err_pattern: ($) => seq('Err', '(', field('binding', $._pattern_binding), ')'),
    int_pattern: ($) => seq(optional('-'), $.integer_literal),
    wildcard_pattern: (_) => '_',

    enum_variant_pattern: ($) => seq(
      field('enum', $.identifier),
      optional($.type_arguments),
      '.',
      field('variant', $.identifier),
      optional(seq('(', field('binding', $._pattern_binding), ')')),
    ),

    _pattern_binding: ($) => choice($.wildcard_pattern, $.identifier),

    // Expressions (precedence matches src/parser.rs)
    _expression: ($) => choice(
      $.binary_expression,
      $.unary_expression,
      $.method_call_expression,
      $.field_expression,
      $.index_expression,
      $.try_expression,
      $._primary_expression,
    ),

    _expression_no_struct: ($) => choice(
      alias($.binary_expression_no_struct, $.binary_expression),
      alias($.unary_expression_no_struct, $.unary_expression),
      alias($.method_call_expression_no_struct, $.method_call_expression),
      alias($.field_expression_no_struct, $.field_expression),
      alias($.index_expression_no_struct, $.index_expression),
      alias($.try_expression_no_struct, $.try_expression),
      $._primary_expression_no_struct,
    ),

    binary_expression: ($) => choice(
      prec.left(PREC.OR, seq($._expression, '||', $._expression)),
      prec.left(PREC.AND, seq($._expression, '&&', $._expression)),
      prec.left(PREC.BIT_OR, seq($._expression, '|', $._expression)),
      prec.left(PREC.BIT_XOR, seq($._expression, '^', $._expression)),
      prec.left(PREC.BIT_AND, seq($._expression, '&', $._expression)),
      prec.left(PREC.EQUALITY, seq($._expression, choice('==', '!='), $._expression)),
      prec.left(PREC.COMPARE, seq($._expression, choice('<', '<=', '>', '>='), $._expression)),
      prec.left(PREC.SHIFT, seq($._expression, choice('<<', '>>'), $._expression)),
      prec.left(PREC.ADD, seq($._expression, choice('+', '-'), $._expression)),
      prec.left(PREC.MUL, seq($._expression, choice('*', '/', '%'), $._expression)),
    ),

    binary_expression_no_struct: ($) => choice(
      prec.left(PREC.OR, seq($._expression_no_struct, '||', $._expression_no_struct)),
      prec.left(PREC.AND, seq($._expression_no_struct, '&&', $._expression_no_struct)),
      prec.left(PREC.BIT_OR, seq($._expression_no_struct, '|', $._expression_no_struct)),
      prec.left(PREC.BIT_XOR, seq($._expression_no_struct, '^', $._expression_no_struct)),
      prec.left(PREC.BIT_AND, seq($._expression_no_struct, '&', $._expression_no_struct)),
      prec.left(PREC.EQUALITY, seq($._expression_no_struct, choice('==', '!='), $._expression_no_struct)),
      prec.left(PREC.COMPARE, seq($._expression_no_struct, choice('<', '<=', '>', '>='), $._expression_no_struct)),
      prec.left(PREC.SHIFT, seq($._expression_no_struct, choice('<<', '>>'), $._expression_no_struct)),
      prec.left(PREC.ADD, seq($._expression_no_struct, choice('+', '-'), $._expression_no_struct)),
      prec.left(PREC.MUL, seq($._expression_no_struct, choice('*', '/', '%'), $._expression_no_struct)),
    ),

    unary_expression: ($) => prec.right(PREC.UNARY, seq(
      field('operator', choice('!', '-', '~')),
      field('operand', $._expression),
    )),

    unary_expression_no_struct: ($) => prec.right(PREC.UNARY, seq(
      field('operator', choice('!', '-', '~')),
      field('operand', $._expression_no_struct),
    )),

    method_call_expression: ($) => prec.left(PREC.POSTFIX, seq(
      field('receiver', $._expression),
      '.',
      field('method', $.identifier),
      field('arguments', $.argument_list),
    )),

    method_call_expression_no_struct: ($) => prec.left(PREC.POSTFIX, seq(
      field('receiver', $._expression_no_struct),
      '.',
      field('method', $.identifier),
      field('arguments', $.argument_list),
    )),

    field_expression: ($) => prec.left(PREC.POSTFIX, seq(
      field('object', $._expression),
      '.',
      field('field', $.identifier),
    )),

    field_expression_no_struct: ($) => prec.left(PREC.POSTFIX, seq(
      field('object', $._expression_no_struct),
      '.',
      field('field', $.identifier),
    )),

    index_expression: ($) => prec.left(PREC.POSTFIX, seq(
      field('object', $._expression),
      '[',
      field('index', $._expression),
      ']',
    )),

    index_expression_no_struct: ($) => prec.left(PREC.POSTFIX, seq(
      field('object', $._expression_no_struct),
      '[',
      field('index', $._expression),
      ']',
    )),

    try_expression: ($) => prec.left(PREC.POSTFIX, seq(
      field('value', $._expression),
      '?',
    )),

    try_expression_no_struct: ($) => prec.left(PREC.POSTFIX, seq(
      field('value', $._expression_no_struct),
      '?',
    )),

    _primary_expression: ($) => choice(
      $._primary_common,
      $.struct_literal,
    ),

    _primary_expression_no_struct: ($) => $._primary_common,

    _primary_common: ($) => choice(
      $.integer_literal,
      $.float_literal,
      $.boolean_literal,
      $.string_literal,
      $.some_expression,
      $.none_expression,
      $.ok_expression,
      $.err_expression,
      $.vec_literal,
      $.typed_vec_constructor,
      $.typed_map_constructor,
      $.closure_expression,
      $.match_expression,
      $.enum_literal,
      $.call_expression,
      $.parenthesized_expression,
      $.identifier,
    ),

    argument_list: ($) => seq(
      '(',
      commaSep($._expression),
      ')',
    ),

    some_expression: ($) => seq('Some', '(', $._expression, ')'),
    none_expression: (_) => 'None',
    ok_expression: ($) => seq('Ok', '(', $._expression, ')'),
    err_expression: ($) => seq('Err', '(', $._expression, ')'),

    vec_literal: ($) => seq('[', commaSep($._expression), ']'),

    typed_vec_constructor: ($) => seq(
      'vec',
      '[',
      field('element_type', $._type),
      ']',
      '(',
      ')',
    ),

    typed_map_constructor: ($) => seq(
      'map',
      '[',
      field('key_type', $._type),
      ',',
      field('value_type', $._type),
      ']',
      '(',
      ')',
    ),

    closure_expression: ($) => seq(
      'fn',
      field('parameters', $.parameter_list),
      optional(seq('->', field('return_type', $._type))),
      optional($.uses_clause),
      field('body', $.block),
    ),

    match_expression: ($) => seq(
      'match',
      field('value', $._expression_no_struct),
      '{',
      commaSep($.match_expr_arm),
      '}',
    ),

    match_expr_arm: ($) => seq(
      field('pattern', $._pattern),
      '=>',
      field('value', $._expression),
    ),

    struct_literal: ($) => seq(
      field('name', $.identifier),
      optional($.type_arguments),
      '{',
      commaSep($.struct_field_init),
      '}',
    ),

    struct_field_init: ($) => seq(
      field('name', $.identifier),
      ':',
      field('value', $._expression),
    ),

    enum_literal: ($) => seq(
      field('enum', $.identifier),
      optional($.type_arguments),
      '.',
      field('variant', $.identifier),
      optional(seq('(', field('payload', $._expression), ')')),
    ),

    call_expression: ($) => seq(
      field('callee', $.identifier),
      field('arguments', $.argument_list),
    ),

    parenthesized_expression: ($) => seq('(', $._expression, ')'),

    // Tokens (src/lexer.rs)
    integer_literal: (_) => /[0-9]+/,

    float_literal: (_) => /[0-9]+\.[0-9]+/,

    boolean_literal: (_) => choice('true', 'false'),

    string_literal: (_) => seq(
      '"',
      repeat(choice(
        /[^"\\\n]+/,
        seq('\\', choice('n', 'r', 't', '"', '\\', /x[0-9a-fA-F]{2}/, /./)),
      )),
      '"',
    ),

    identifier: (_) => /[A-Za-z_][A-Za-z0-9_]*/,
  },
});
