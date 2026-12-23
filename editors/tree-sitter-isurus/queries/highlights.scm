; Comments
(line_comment) @comment

; Keywords
[
  "mod"
  "import"
  "pub"
  "struct"
  "enum"
  "fn"
  "uses"
  "pre"
  "post"
  "let"
  "mut"
  "if"
  "else"
  "while"
  "for"
  "in"
  "match"
  "scope"
  "spawn"
  "return"
  "continue"
  "break"
  "linear"
  "extern"
  "trait"
  "impl"
  "invariant"
] @keyword

; Builtin constructors / variants
[
  "Some"
  "None"
  "Ok"
  "Err"
] @constructor.builtin

; Literals
(boolean_literal) @constant.builtin
(integer_literal) @number
(float_literal) @number.float
(string_literal) @string

; Types
(primitive_type) @type.builtin
[
  "tensor"
  "bytes"
  "secret"
  "untrusted"
  "canary"
  "uncertain"
  "opt"
  "res"
  "vec"
  "map"
] @type.builtin

(struct_declaration name: (identifier) @type.definition)
(enum_declaration name: (identifier) @type.definition)
(trait_declaration name: (identifier) @type.definition)
(impl_declaration trait: (identifier) @type)
(named_type (identifier) @type)
(generic_type name: (identifier) @type)
(type_parameter name: (identifier) @type.parameter)
(enum_variant name: (identifier) @constant)
(enum_variant_pattern enum: (identifier) @type variant: (identifier) @constant)
(enum_literal enum: (identifier) @type variant: (identifier) @constant)

; Attributes
(attribute name: (identifier) @attribute)

; Capabilities
(capability domain: (identifier) @module)
(capability sub: (identifier) @property)

; Functions & methods
(function_declaration name: (identifier) @function)
(function_signature_or_declaration name: (identifier) @function)
(call_expression callee: (identifier) @function.call)
(spawn_statement callee: (identifier) @function.call)
(method_call_expression method: (identifier) @function.method.call)

; Variables, parameters, fields
(parameter name: (identifier) @variable.parameter)
(let_statement name: (identifier) @variable)
(post_clause result: (identifier) @variable.parameter)
(struct_field name: (identifier) @property)
(struct_field_init name: (identifier) @property)
(field_expression field: (identifier) @property)
(field_assignment_statement field: (identifier) @property)

; Operators & punctuation
[
  "+"
  "-"
  "*"
  "/"
  "%"
  "&"
  "|"
  "^"
  "~"
  "<<"
  ">>"
  "=="
  "!="
  "<"
  "<="
  ">"
  ">="
  "&&"
  "||"
  "!"
  "="
  "?"
  "->"
  "=>"
] @operator

[
  "("
  ")"
  "{"
  "}"
  "["
  "]"
] @punctuation.bracket

[
  ","
  ":"
  "."
  ";"
] @punctuation.delimiter
