//! Portable SIMD type definitions, builtin signatures, and C99 emission helpers
//! for Isurus v3.1 (Track 1: Peak Performance).
//!
//! Zero external dependencies (Rust `std` only). Mirrors the descriptor pattern
//! used by `src/pqc.rs` so it can be wired directly into `checker.rs` and
//! `codegen_c.rs` with an `emits_simd` flag that conditionally splices
//! `runtime/isurus_simd.h`.

/// Fixed-width SIMD vector types exposed by `runtime/isurus_simd.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SimdType {
    /// 4 x f32 (128-bit) -> `isurus_vec4f`
    Vec4f,
    /// 8 x f32 (256-bit; paired SSE2 `vec4f` on x86 without AVX) -> `isurus_vec8f`
    Vec8f,
    /// 4 x i32 (128-bit) -> `isurus_vec4i`
    Vec4i,
}

impl SimdType {
    /// All supported SIMD vector types.
    pub const ALL: [SimdType; 3] = [SimdType::Vec4f, SimdType::Vec8f, SimdType::Vec4i];

    /// Isurus surface type name.
    pub fn name(self) -> &'static str {
        match self {
            SimdType::Vec4f => "Vec4f",
            SimdType::Vec8f => "Vec8f",
            SimdType::Vec4i => "Vec4i",
        }
    }

    /// Corresponding C99 typedef name in `isurus_simd.h`.
    pub fn c_name(self) -> &'static str {
        match self {
            SimdType::Vec4f => "isurus_vec4f",
            SimdType::Vec8f => "isurus_vec8f",
            SimdType::Vec4i => "isurus_vec4i",
        }
    }

    /// Element scalar type in C99.
    pub fn c_elem_type(self) -> &'static str {
        match self {
            SimdType::Vec4f | SimdType::Vec8f => "float",
            SimdType::Vec4i => "int32_t",
        }
    }

    /// Lane count.
    pub fn lanes(self) -> usize {
        match self {
            SimdType::Vec4f => 4,
            SimdType::Vec8f => 8,
            SimdType::Vec4i => 4,
        }
    }

    /// Total size in bytes.
    pub fn byte_size(self) -> usize {
        self.lanes() * 4
    }

    /// Short prefix used in builtin and C function names.
    pub fn prefix(self) -> &'static str {
        match self {
            SimdType::Vec4f => "vec4f",
            SimdType::Vec8f => "vec8f",
            SimdType::Vec4i => "vec4i",
        }
    }

    /// Parse a surface type name into a `SimdType`.
    pub fn from_name(name: &str) -> Option<SimdType> {
        match name {
            "Vec4f" | "vec4f" => Some(SimdType::Vec4f),
            "Vec8f" | "vec8f" => Some(SimdType::Vec8f),
            "Vec4i" | "vec4i" => Some(SimdType::Vec4i),
            _ => None,
        }
    }
}

/// Supported SIMD primitive operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SimdOp {
    Splat,
    Load,
    Store,
    Add,
    Sub,
    Mul,
    Fma,
    Hsum,
    Dot,
}

impl SimdOp {
    /// All supported SIMD operations.
    pub const ALL: [SimdOp; 9] = [
        SimdOp::Splat,
        SimdOp::Load,
        SimdOp::Store,
        SimdOp::Add,
        SimdOp::Sub,
        SimdOp::Mul,
        SimdOp::Fma,
        SimdOp::Hsum,
        SimdOp::Dot,
    ];

    /// Operation suffix used in builtin and C function names.
    pub fn suffix(self) -> &'static str {
        match self {
            SimdOp::Splat => "splat",
            SimdOp::Load => "load",
            SimdOp::Store => "store",
            SimdOp::Add => "add",
            SimdOp::Sub => "sub",
            SimdOp::Mul => "mul",
            SimdOp::Fma => "fma",
            SimdOp::Hsum => "hsum",
            SimdOp::Dot => "dot",
        }
    }

    fn from_suffix(s: &str) -> Option<SimdOp> {
        match s {
            "splat" => Some(SimdOp::Splat),
            "load" => Some(SimdOp::Load),
            "store" => Some(SimdOp::Store),
            "add" => Some(SimdOp::Add),
            "sub" => Some(SimdOp::Sub),
            "mul" => Some(SimdOp::Mul),
            "fma" => Some(SimdOp::Fma),
            "hsum" => Some(SimdOp::Hsum),
            "dot" => Some(SimdOp::Dot),
            _ => None,
        }
    }
}

/// Parameter or return type descriptor for a SIMD builtin (compiler-agnostic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimdValueType {
    Vector(SimdType),
    ScalarF32,
    ScalarI32,
    ConstPtrF32,
    MutPtrF32,
    ConstPtrI32,
    MutPtrI32,
    Unit,
}

impl SimdValueType {
    pub fn c_type(self) -> &'static str {
        match self {
            SimdValueType::Vector(t) => t.c_name(),
            SimdValueType::ScalarF32 => "float",
            SimdValueType::ScalarI32 => "int32_t",
            SimdValueType::ConstPtrF32 => "const float *",
            SimdValueType::MutPtrF32 => "float *",
            SimdValueType::ConstPtrI32 => "const int32_t *",
            SimdValueType::MutPtrI32 => "int32_t *",
            SimdValueType::Unit => "void",
        }
    }
}

/// Signature descriptor for a SIMD builtin function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimdBuiltin {
    pub vec_type: SimdType,
    pub op: SimdOp,
    pub name: &'static str,
    pub c_fn: &'static str,
    pub params: Vec<SimdValueType>,
    pub ret: SimdValueType,
}

/// Look up a SIMD builtin by its Isurus surface name (e.g. `simd_vec4f_fma`).
pub fn lookup_builtin(name: &str) -> Option<SimdBuiltin> {
    let rest = name.strip_prefix("simd_")?;
    let (ty_str, op_str) = rest.split_once('_')?;
    let vec_type = SimdType::from_name(ty_str)?;
    let op = SimdOp::from_suffix(op_str)?;
    let (isurus_name, c_fn) = canonical_names(vec_type, op);
    let scalar = match vec_type {
        SimdType::Vec4f | SimdType::Vec8f => SimdValueType::ScalarF32,
        SimdType::Vec4i => SimdValueType::ScalarI32,
    };
    let const_ptr = match vec_type {
        SimdType::Vec4f | SimdType::Vec8f => SimdValueType::ConstPtrF32,
        SimdType::Vec4i => SimdValueType::ConstPtrI32,
    };
    let mut_ptr = match vec_type {
        SimdType::Vec4f | SimdType::Vec8f => SimdValueType::MutPtrF32,
        SimdType::Vec4i => SimdValueType::MutPtrI32,
    };
    let v = SimdValueType::Vector(vec_type);

    let (params, ret) = match op {
        SimdOp::Splat => (vec![scalar], v),
        SimdOp::Load => (vec![const_ptr], v),
        SimdOp::Store => (vec![mut_ptr, v], SimdValueType::Unit),
        SimdOp::Add | SimdOp::Sub | SimdOp::Mul => (vec![v, v], v),
        SimdOp::Fma => (vec![v, v, v], v),
        SimdOp::Hsum => (vec![v], scalar),
        SimdOp::Dot => (vec![v, v], scalar),
    };

    Some(SimdBuiltin {
        vec_type,
        op,
        name: isurus_name,
        c_fn,
        params,
        ret,
    })
}

/// Returns true if `name` is a recognized Isurus SIMD builtin.
pub fn is_simd_builtin(name: &str) -> bool {
    lookup_builtin(name).is_some()
}

/// Canonical `(isurus_name, c_fn_name)` pair for a `(SimdType, SimdOp)`.
pub fn canonical_names(ty: SimdType, op: SimdOp) -> (&'static str, &'static str) {
    match (ty, op) {
        (SimdType::Vec4f, SimdOp::Splat) => ("simd_vec4f_splat", "isurus_vec4f_splat"),
        (SimdType::Vec4f, SimdOp::Load) => ("simd_vec4f_load", "isurus_vec4f_load"),
        (SimdType::Vec4f, SimdOp::Store) => ("simd_vec4f_store", "isurus_vec4f_store"),
        (SimdType::Vec4f, SimdOp::Add) => ("simd_vec4f_add", "isurus_vec4f_add"),
        (SimdType::Vec4f, SimdOp::Sub) => ("simd_vec4f_sub", "isurus_vec4f_sub"),
        (SimdType::Vec4f, SimdOp::Mul) => ("simd_vec4f_mul", "isurus_vec4f_mul"),
        (SimdType::Vec4f, SimdOp::Fma) => ("simd_vec4f_fma", "isurus_vec4f_fma"),
        (SimdType::Vec4f, SimdOp::Hsum) => ("simd_vec4f_hsum", "isurus_vec4f_hsum"),
        (SimdType::Vec4f, SimdOp::Dot) => ("simd_vec4f_dot", "isurus_vec4f_dot"),
        (SimdType::Vec8f, SimdOp::Splat) => ("simd_vec8f_splat", "isurus_vec8f_splat"),
        (SimdType::Vec8f, SimdOp::Load) => ("simd_vec8f_load", "isurus_vec8f_load"),
        (SimdType::Vec8f, SimdOp::Store) => ("simd_vec8f_store", "isurus_vec8f_store"),
        (SimdType::Vec8f, SimdOp::Add) => ("simd_vec8f_add", "isurus_vec8f_add"),
        (SimdType::Vec8f, SimdOp::Sub) => ("simd_vec8f_sub", "isurus_vec8f_sub"),
        (SimdType::Vec8f, SimdOp::Mul) => ("simd_vec8f_mul", "isurus_vec8f_mul"),
        (SimdType::Vec8f, SimdOp::Fma) => ("simd_vec8f_fma", "isurus_vec8f_fma"),
        (SimdType::Vec8f, SimdOp::Hsum) => ("simd_vec8f_hsum", "isurus_vec8f_hsum"),
        (SimdType::Vec8f, SimdOp::Dot) => ("simd_vec8f_dot", "isurus_vec8f_dot"),
        (SimdType::Vec4i, SimdOp::Splat) => ("simd_vec4i_splat", "isurus_vec4i_splat"),
        (SimdType::Vec4i, SimdOp::Load) => ("simd_vec4i_load", "isurus_vec4i_load"),
        (SimdType::Vec4i, SimdOp::Store) => ("simd_vec4i_store", "isurus_vec4i_store"),
        (SimdType::Vec4i, SimdOp::Add) => ("simd_vec4i_add", "isurus_vec4i_add"),
        (SimdType::Vec4i, SimdOp::Sub) => ("simd_vec4i_sub", "isurus_vec4i_sub"),
        (SimdType::Vec4i, SimdOp::Mul) => ("simd_vec4i_mul", "isurus_vec4i_mul"),
        (SimdType::Vec4i, SimdOp::Fma) => ("simd_vec4i_fma", "isurus_vec4i_fma"),
        (SimdType::Vec4i, SimdOp::Hsum) => ("simd_vec4i_hsum", "isurus_vec4i_hsum"),
        (SimdType::Vec4i, SimdOp::Dot) => ("simd_vec4i_dot", "isurus_vec4i_dot"),
    }
}

/// All 27 SIMD builtin surface names.
pub fn all_builtins() -> Vec<&'static str> {
    let mut out = Vec::with_capacity(SimdType::ALL.len() * SimdOp::ALL.len());
    for ty in SimdType::ALL {
        for op in SimdOp::ALL {
            out.push(canonical_names(ty, op).0);
        }
    }
    out
}

/// Emit a C99 call expression for a SIMD builtin given pre-rendered C argument strings.
pub fn emit_c_call(builtin: &SimdBuiltin, args: &[String]) -> Result<String, String> {
    if args.len() != builtin.params.len() {
        return Err(format!(
            "{} expects {} argument(s), got {}",
            builtin.name,
            builtin.params.len(),
            args.len()
        ));
    }
    Ok(format!("{}({})", builtin.c_fn, args.join(", ")))
}

/// Emit a C99 variable declaration initialized with a SIMD splat expression.
pub fn emit_c_splat_decl(ty: SimdType, var_name: &str, scalar_expr: &str) -> String {
    let (_, c_fn) = canonical_names(ty, SimdOp::Splat);
    format!("{} {} = {}({});", ty.c_name(), var_name, c_fn, scalar_expr)
}

/// Emit the C99 `#include` directive for standalone builds (single-file codegen
/// should instead splice `include_str!("../runtime/isurus_simd.h")`).
pub fn emit_c_include() -> &'static str {
    "#include \"isurus_simd.h\"\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_metadata_is_consistent() {
        assert_eq!(SimdType::Vec4f.lanes(), 4);
        assert_eq!(SimdType::Vec4f.byte_size(), 16);
        assert_eq!(SimdType::Vec4f.c_name(), "isurus_vec4f");
        assert_eq!(SimdType::Vec4f.c_elem_type(), "float");

        assert_eq!(SimdType::Vec8f.lanes(), 8);
        assert_eq!(SimdType::Vec8f.byte_size(), 32);
        assert_eq!(SimdType::Vec8f.c_name(), "isurus_vec8f");
        assert_eq!(SimdType::Vec8f.c_elem_type(), "float");

        assert_eq!(SimdType::Vec4i.lanes(), 4);
        assert_eq!(SimdType::Vec4i.byte_size(), 16);
        assert_eq!(SimdType::Vec4i.c_name(), "isurus_vec4i");
        assert_eq!(SimdType::Vec4i.c_elem_type(), "int32_t");
    }

    #[test]
    fn all_27_builtins_resolve() {
        let names = all_builtins();
        assert_eq!(names.len(), 27);
        for name in names {
            let b = lookup_builtin(name).expect("builtin should resolve");
            assert_eq!(b.name, name);
            assert!(b.c_fn.starts_with("isurus_"));
            assert!(is_simd_builtin(name));
        }
        assert!(!is_simd_builtin("simd_vec16f_add"));
        assert!(!is_simd_builtin("unknown_fn"));
    }

    #[test]
    fn fma_and_dot_signatures_match() {
        let fma = lookup_builtin("simd_vec8f_fma").unwrap();
        assert_eq!(fma.params.len(), 3);
        assert_eq!(fma.ret, SimdValueType::Vector(SimdType::Vec8f));
        assert_eq!(fma.ret.c_type(), "isurus_vec8f");

        let dot = lookup_builtin("simd_vec4i_dot").unwrap();
        assert_eq!(dot.params.len(), 2);
        assert_eq!(dot.ret, SimdValueType::ScalarI32);
        assert_eq!(dot.ret.c_type(), "int32_t");

        let store = lookup_builtin("simd_vec4f_store").unwrap();
        assert_eq!(store.params, vec![SimdValueType::MutPtrF32, SimdValueType::Vector(SimdType::Vec4f)]);
        assert_eq!(store.ret, SimdValueType::Unit);
    }

    #[test]
    fn emit_c_helpers_format_correctly() {
        let add = lookup_builtin("simd_vec4f_add").unwrap();
        let call = emit_c_call(&add, &["a".into(), "b".into()]).unwrap();
        assert_eq!(call, "isurus_vec4f_add(a, b)");

        let err = emit_c_call(&add, &["a".into()]);
        assert!(err.is_err());

        let decl = emit_c_splat_decl(SimdType::Vec8f, "acc", "0.0f");
        assert_eq!(decl, "isurus_vec8f acc = isurus_vec8f_splat(0.0f);");
        assert_eq!(emit_c_include(), "#include \"isurus_simd.h\"\n");
    }
}
