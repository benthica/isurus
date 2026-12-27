//! Real Cranelift native JIT backend (`cranelift-jit` / `cranelift-frontend` / `cranelift-module`)
//! for YDIR v1/v2 modules.
//!
//! Compiles scalar arithmetic (with checked i64 overflow & div/mod-by-zero traps),
//! branching, loops (`while`/`for`), recursion, direct user calls, `struct` field
//! load/store via native memory ops, `enum`/`match`/`opt`/`res`/`?` tag+payload
//! dispatch, and `vec`/`map`/`str`/I/O via JIT-imported `extern "C"` symbols from `rt.rs`.

use std::collections::HashMap;

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::types;
use cranelift_codegen::ir::{AbiParam, InstBuilder, MemFlags, Type as ClType, Value as ClVal};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use cranelift_jit::{JITBuilder, JITModule};
use cranelift_module::{DataDescription, FuncId, Linkage, Module};

use crate::ir_types::{YdirExpr, YdirFunction, YdirModule, YdirPattern, YdirStmt};
use crate::rt;

#[derive(Debug)]
pub enum JitError {
    /// Construct or builtin not supported by JIT lowering (caller may fall back to eval or exit 75).
    Unsupported(String),
    /// Cranelift ISA / verification / compilation error.
    Compile(String),
}

impl std::fmt::Display for JitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JitError::Unsupported(msg) => write!(f, "jit unsupported: {msg}"),
            JitError::Compile(msg) => write!(f, "jit compile error: {msg}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JTy {
    I64,
    U64,
    F64,
    Bool,
    Unit,
    Str,
    Vec(Box<JTy>),
    Map(Box<JTy>, Box<JTy>),
    Opt(Box<JTy>),
    Res(Box<JTy>, Box<JTy>),
    Struct(String),
    Enum(String),
}

impl JTy {
    fn cl_type(&self) -> ClType {
        match self {
            JTy::F64 => types::F64,
            _ => types::I64,
        }
    }

    fn from_name(name: &str, struct_names: &HashMap<String, HashMap<String, usize>>, enum_names: &HashMap<String, HashMap<String, i64>>) -> JTy {
        match name {
            "i64" => JTy::I64,
            "u8" | "u32" | "u64" => JTy::U64,
            "f32" | "f64" => JTy::F64,
            "bool" => JTy::Bool,
            "unit" => JTy::Unit,
            "str" => JTy::Str,
            _ => {
                if let Some(inner) = name.strip_prefix("vec[").and_then(|s| s.strip_suffix(']')) {
                    JTy::Vec(Box::new(Self::from_name(inner.trim(), struct_names, enum_names)))
                } else if let Some(inner) = name.strip_prefix("opt[").and_then(|s| s.strip_suffix(']')) {
                    JTy::Opt(Box::new(Self::from_name(inner.trim(), struct_names, enum_names)))
                } else if let Some(inner) = name.strip_prefix("map[").and_then(|s| s.strip_suffix(']')) {
                    if let Some((k, v)) = split_top_level_comma(inner) {
                        JTy::Map(
                            Box::new(Self::from_name(k.trim(), struct_names, enum_names)),
                            Box::new(Self::from_name(v.trim(), struct_names, enum_names)),
                        )
                    } else {
                        JTy::Map(Box::new(JTy::Str), Box::new(JTy::I64))
                    }
                } else if let Some(inner) = name.strip_prefix("res[").and_then(|s| s.strip_suffix(']')) {
                    if let Some((ok, err)) = split_top_level_comma(inner) {
                        JTy::Res(
                            Box::new(Self::from_name(ok.trim(), struct_names, enum_names)),
                            Box::new(Self::from_name(err.trim(), struct_names, enum_names)),
                        )
                    } else {
                        JTy::Res(Box::new(JTy::I64), Box::new(JTy::Str))
                    }
                } else if enum_names.contains_key(name) {
                    JTy::Enum(name.to_string())
                } else {
                    JTy::Struct(name.to_string())
                }
            }
        }
    }
}

fn split_top_level_comma(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return Some((&s[..idx], &s[idx + 1..])),
            _ => {}
        }
    }
    None
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
struct RtSyms {
    struct_alloc: FuncId,
    enum_alloc: FuncId,
    str_from_utf8: FuncId,
    str_concat: FuncId,
    str_len: FuncId,
    str_eq: FuncId,
    str_contains: FuncId,
    i64_to_str: FuncId,
    f64_to_str: FuncId,
    bool_to_str: FuncId,
    vec_new: FuncId,
    vec_clone: FuncId,
    vec_push: FuncId,
    vec_pop: FuncId,
    vec_get: FuncId,
    vec_get_unchecked: FuncId,
    vec_set: FuncId,
    vec_len: FuncId,
    vec_clear: FuncId,
    map_new: FuncId,
    map_clone: FuncId,
    map_set_str: FuncId,
    map_get_str: FuncId,
    map_has_str: FuncId,
    map_remove_str: FuncId,
    map_set_i64: FuncId,
    map_get_i64: FuncId,
    map_has_i64: FuncId,
    map_len: FuncId,
    println_str: FuncId,
    print_str: FuncId,
    print_i64: FuncId,
    print_u64: FuncId,
    print_f64: FuncId,
    print_bool: FuncId,
    assert_fn: FuncId,
    assert_eq_i64: FuncId,
    assert_eq_str: FuncId,
    arith_trap: FuncId,
}

struct JitCompiler {
    module: JITModule,
    rt: RtSyms,
    user_fns: HashMap<String, (FuncId, Vec<JTy>, JTy)>,
    struct_fields: HashMap<String, HashMap<String, usize>>,
    struct_field_types: HashMap<String, HashMap<String, JTy>>,
    enum_tags: HashMap<String, HashMap<String, i64>>,
    enum_payload_types: HashMap<String, HashMap<String, JTy>>,
    next_str_id: usize,
}

impl JitCompiler {
    fn new(ydir: &YdirModule) -> Result<Self, JitError> {
        let mut flag_builder = settings::builder();
        flag_builder
            .set("opt_level", "speed")
            .map_err(|e| JitError::Compile(format!("set opt_level: {e}")))?;
        let isa_builder = cranelift_native::builder()
            .map_err(|e| JitError::Compile(format!("native ISA unavailable: {e}")))?;
        // x86-64 Runtime symbols can be outside the range of a direct
        // PC-relative call; GOT/PLT relocations handle that. On AArch64,
        // cranelift-jit 0.116 only supports non-PIC relocations.
        let is_x86_64 = format!("{:?}", isa_builder.triple().architecture).contains("X86_64");
        let pic = if is_x86_64 { "true" } else { "false" };
        for (flag, value) in [("is_pic", pic), ("use_colocated_libcalls", "false")] {
            flag_builder
                .set(flag, value)
                .map_err(|e| JitError::Compile(format!("set {flag}: {e}")))?;
        }
        let isa = isa_builder
            .finish(settings::Flags::new(flag_builder))
            .map_err(|e| JitError::Compile(format!("finish ISA: {e}")))?;

        let mut builder = JITBuilder::with_isa(isa, cranelift_module::default_libcall_names());

        // Register all runtime C-ABI symbols.
        builder.symbol("isurus_rt_struct_alloc", rt::isurus_rt_struct_alloc as *const u8);
        builder.symbol("isurus_rt_enum_alloc", rt::isurus_rt_enum_alloc as *const u8);
        builder.symbol("isurus_rt_str_from_utf8", rt::isurus_rt_str_from_utf8 as *const u8);
        builder.symbol("isurus_rt_str_concat", rt::isurus_rt_str_concat as *const u8);
        builder.symbol("isurus_rt_str_len", rt::isurus_rt_str_len as *const u8);
        builder.symbol("isurus_rt_str_eq", rt::isurus_rt_str_eq as *const u8);
        builder.symbol("isurus_rt_str_contains", rt::isurus_rt_str_contains as *const u8);
        builder.symbol("isurus_rt_i64_to_str", rt::isurus_rt_i64_to_str as *const u8);
        builder.symbol("isurus_rt_f64_to_str", rt::isurus_rt_f64_to_str as *const u8);
        builder.symbol("isurus_rt_bool_to_str", rt::isurus_rt_bool_to_str as *const u8);
        builder.symbol("isurus_rt_vec_new", rt::isurus_rt_vec_new as *const u8);
        builder.symbol("isurus_rt_vec_clone", rt::isurus_rt_vec_clone as *const u8);
        builder.symbol("isurus_rt_vec_push", rt::isurus_rt_vec_push as *const u8);
        builder.symbol("isurus_rt_vec_pop", rt::isurus_rt_vec_pop as *const u8);
        builder.symbol("isurus_rt_vec_get", rt::isurus_rt_vec_get as *const u8);
        builder.symbol("isurus_rt_vec_get_unchecked", rt::isurus_rt_vec_get_unchecked as *const u8);
        builder.symbol("isurus_rt_vec_set", rt::isurus_rt_vec_set as *const u8);
        builder.symbol("isurus_rt_vec_len", rt::isurus_rt_vec_len as *const u8);
        builder.symbol("isurus_rt_vec_clear", rt::isurus_rt_vec_clear as *const u8);
        builder.symbol("isurus_rt_map_new", rt::isurus_rt_map_new as *const u8);
        builder.symbol("isurus_rt_map_clone", rt::isurus_rt_map_clone as *const u8);
        builder.symbol("isurus_rt_map_set_str", rt::isurus_rt_map_set_str as *const u8);
        builder.symbol("isurus_rt_map_get_str", rt::isurus_rt_map_get_str as *const u8);
        builder.symbol("isurus_rt_map_has_str", rt::isurus_rt_map_has_str as *const u8);
        builder.symbol("isurus_rt_map_remove_str", rt::isurus_rt_map_remove_str as *const u8);
        builder.symbol("isurus_rt_map_set_i64", rt::isurus_rt_map_set_i64 as *const u8);
        builder.symbol("isurus_rt_map_get_i64", rt::isurus_rt_map_get_i64 as *const u8);
        builder.symbol("isurus_rt_map_has_i64", rt::isurus_rt_map_has_i64 as *const u8);
        builder.symbol("isurus_rt_map_len", rt::isurus_rt_map_len as *const u8);
        builder.symbol("isurus_rt_println_str", rt::isurus_rt_println_str as *const u8);
        builder.symbol("isurus_rt_print_str", rt::isurus_rt_print_str as *const u8);
        builder.symbol("isurus_rt_print_i64", rt::isurus_rt_print_i64 as *const u8);
        builder.symbol("isurus_rt_print_u64", rt::isurus_rt_print_u64 as *const u8);
        builder.symbol("isurus_rt_print_f64", rt::isurus_rt_print_f64 as *const u8);
        builder.symbol("isurus_rt_print_bool", rt::isurus_rt_print_bool as *const u8);
        builder.symbol("isurus_rt_assert", rt::isurus_rt_assert as *const u8);
        builder.symbol("isurus_rt_assert_eq_i64", rt::isurus_rt_assert_eq_i64 as *const u8);
        builder.symbol("isurus_rt_assert_eq_str", rt::isurus_rt_assert_eq_str as *const u8);
        builder.symbol("isurus_rt_arith_trap", rt::isurus_rt_arith_trap as *const u8);

        let mut module = JITModule::new(builder);
        let ptr_ty = module.target_config().pointer_type();

        let rt = RtSyms {
            struct_alloc: decl_rt(&mut module, "isurus_rt_struct_alloc", &[types::I64], Some(types::I64))?,
            enum_alloc: decl_rt(&mut module, "isurus_rt_enum_alloc", &[types::I64, types::I64], Some(types::I64))?,
            str_from_utf8: decl_rt(&mut module, "isurus_rt_str_from_utf8", &[ptr_ty, types::I64], Some(types::I64))?,
            str_concat: decl_rt(&mut module, "isurus_rt_str_concat", &[types::I64, types::I64], Some(types::I64))?,
            str_len: decl_rt(&mut module, "isurus_rt_str_len", &[types::I64], Some(types::I64))?,
            str_eq: decl_rt(&mut module, "isurus_rt_str_eq", &[types::I64, types::I64], Some(types::I64))?,
            str_contains: decl_rt(&mut module, "isurus_rt_str_contains", &[types::I64, types::I64], Some(types::I64))?,
            i64_to_str: decl_rt(&mut module, "isurus_rt_i64_to_str", &[types::I64], Some(types::I64))?,
            f64_to_str: decl_rt(&mut module, "isurus_rt_f64_to_str", &[types::F64], Some(types::I64))?,
            bool_to_str: decl_rt(&mut module, "isurus_rt_bool_to_str", &[types::I64], Some(types::I64))?,
            vec_new: decl_rt(&mut module, "isurus_rt_vec_new", &[], Some(types::I64))?,
            vec_clone: decl_rt(&mut module, "isurus_rt_vec_clone", &[types::I64], Some(types::I64))?,
            vec_push: decl_rt(&mut module, "isurus_rt_vec_push", &[types::I64, types::I64], None)?,
            vec_pop: decl_rt(&mut module, "isurus_rt_vec_pop", &[types::I64], Some(types::I64))?,
            vec_get: decl_rt(&mut module, "isurus_rt_vec_get", &[types::I64, types::I64], Some(types::I64))?,
            vec_get_unchecked: decl_rt(&mut module, "isurus_rt_vec_get_unchecked", &[types::I64, types::I64], Some(types::I64))?,
            vec_set: decl_rt(&mut module, "isurus_rt_vec_set", &[types::I64, types::I64, types::I64], None)?,
            vec_len: decl_rt(&mut module, "isurus_rt_vec_len", &[types::I64], Some(types::I64))?,
            vec_clear: decl_rt(&mut module, "isurus_rt_vec_clear", &[types::I64], None)?,
            map_new: decl_rt(&mut module, "isurus_rt_map_new", &[], Some(types::I64))?,
            map_clone: decl_rt(&mut module, "isurus_rt_map_clone", &[types::I64], Some(types::I64))?,
            map_set_str: decl_rt(&mut module, "isurus_rt_map_set_str", &[types::I64, types::I64, types::I64], None)?,
            map_get_str: decl_rt(&mut module, "isurus_rt_map_get_str", &[types::I64, types::I64], Some(types::I64))?,
            map_has_str: decl_rt(&mut module, "isurus_rt_map_has_str", &[types::I64, types::I64], Some(types::I64))?,
            map_remove_str: decl_rt(&mut module, "isurus_rt_map_remove_str", &[types::I64, types::I64], Some(types::I64))?,
            map_set_i64: decl_rt(&mut module, "isurus_rt_map_set_i64", &[types::I64, types::I64, types::I64], None)?,
            map_get_i64: decl_rt(&mut module, "isurus_rt_map_get_i64", &[types::I64, types::I64], Some(types::I64))?,
            map_has_i64: decl_rt(&mut module, "isurus_rt_map_has_i64", &[types::I64, types::I64], Some(types::I64))?,
            map_len: decl_rt(&mut module, "isurus_rt_map_len", &[types::I64], Some(types::I64))?,
            println_str: decl_rt(&mut module, "isurus_rt_println_str", &[types::I64], None)?,
            print_str: decl_rt(&mut module, "isurus_rt_print_str", &[types::I64], None)?,
            print_i64: decl_rt(&mut module, "isurus_rt_print_i64", &[types::I64], None)?,
            print_u64: decl_rt(&mut module, "isurus_rt_print_u64", &[types::I64], None)?,
            print_f64: decl_rt(&mut module, "isurus_rt_print_f64", &[types::F64], None)?,
            print_bool: decl_rt(&mut module, "isurus_rt_print_bool", &[types::I64], None)?,
            assert_fn: decl_rt(&mut module, "isurus_rt_assert", &[types::I64], None)?,
            assert_eq_i64: decl_rt(&mut module, "isurus_rt_assert_eq_i64", &[types::I64, types::I64], None)?,
            assert_eq_str: decl_rt(&mut module, "isurus_rt_assert_eq_str", &[types::I64, types::I64], None)?,
            arith_trap: decl_rt(&mut module, "isurus_rt_arith_trap", &[types::I64], None)?,
        };

        let mut struct_fields: HashMap<String, HashMap<String, usize>> = HashMap::new();
        for s in &ydir.structs {
            let mut fmap = HashMap::new();
            for (idx, f) in s.fields.iter().enumerate() {
                fmap.insert(f.name.clone(), idx);
            }
            struct_fields.insert(s.name.clone(), fmap);
        }

        let mut enum_tags: HashMap<String, HashMap<String, i64>> = HashMap::new();
        for e in &ydir.enums {
            let mut vmap = HashMap::new();
            for v in &e.variants {
                vmap.insert(v.name.clone(), v.tag);
            }
            enum_tags.insert(e.name.clone(), vmap);
        }

        let mut struct_field_types: HashMap<String, HashMap<String, JTy>> = HashMap::new();
        for s in &ydir.structs {
            let mut tmap = HashMap::new();
            for f in &s.fields {
                tmap.insert(f.name.clone(), JTy::from_name(&f.ty, &struct_fields, &enum_tags));
            }
            struct_field_types.insert(s.name.clone(), tmap);
        }

        let mut enum_payload_types: HashMap<String, HashMap<String, JTy>> = HashMap::new();
        for e in &ydir.enums {
            let mut tmap = HashMap::new();
            for v in &e.variants {
                if let Some(pt) = &v.payload_ty {
                    tmap.insert(v.name.clone(), JTy::from_name(pt, &struct_fields, &enum_tags));
                }
            }
            enum_payload_types.insert(e.name.clone(), tmap);
        }

        Ok(Self {
            module,
            rt,
            user_fns: HashMap::new(),
            struct_fields,
            struct_field_types,
            enum_tags,
            enum_payload_types,
            next_str_id: 0,
        })
    }

    fn declare_user_functions(&mut self, funcs: &[YdirFunction]) -> Result<(), JitError> {
        for f in funcs {
            let param_tys: Vec<JTy> = f
                .params
                .iter()
                .map(|p| JTy::from_name(&p.ty, &self.struct_fields, &self.enum_tags))
                .collect();
            let ret_ty = JTy::from_name(&f.ret_ty, &self.struct_fields, &self.enum_tags);
            let mut sig = self.module.make_signature();
            for pt in &param_tys {
                sig.params.push(AbiParam::new(pt.cl_type()));
            }
            sig.returns.push(AbiParam::new(ret_ty.cl_type()));
            let sym_name = format!("__isurus_fn_{}", f.name);
            let id = self
                .module
                .declare_function(&sym_name, Linkage::Local, &sig)
                .map_err(|e| JitError::Compile(format!("declare fn '{}': {e}", f.name)))?;
            self.user_fns.insert(f.name.clone(), (id, param_tys, ret_ty));
        }
        Ok(())
    }

    fn compile_function(&mut self, f: &YdirFunction) -> Result<(), JitError> {
        let (func_id, param_tys, ret_ty) = self
            .user_fns
            .get(&f.name)
            .cloned()
            .ok_or_else(|| JitError::Compile(format!("missing declared fn '{}'", f.name)))?;

        let mut ctx = self.module.make_context();
        for pt in &param_tys {
            ctx.func.signature.params.push(AbiParam::new(pt.cl_type()));
        }
        ctx.func.signature.returns.push(AbiParam::new(ret_ty.cl_type()));

        let mut fb_ctx = FunctionBuilderContext::new();
        {
            let mut builder = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
            let entry_block = builder.create_block();
            builder.append_block_params_for_function_params(entry_block);
            builder.switch_to_block(entry_block);
            builder.seal_block(entry_block);

            let mut fc = FnCompiler {
                jit: self,
                builder,
                vars: HashMap::new(),
                next_var: 0,
                ret_ty: ret_ty.clone(),
                loop_stack: Vec::new(),
                terminated: false,
            };

            let params = fc.builder.block_params(entry_block).to_vec();
            for (i, p) in f.params.iter().enumerate() {
                let ty = param_tys[i].clone();
                let var = fc.declare_var(&p.name, ty.clone());
                fc.builder.def_var(var, params[i]);
            }

            for stmt in &f.body {
                if fc.terminated {
                    break;
                }
                fc.compile_stmt(stmt)?;
            }

            if !fc.terminated {
                let def = fc.default_val(&ret_ty);
                fc.builder.ins().return_(&[def]);
            }

            fc.builder.finalize();
        }

        self.module
            .define_function(func_id, &mut ctx)
            .map_err(|e| JitError::Compile(format!("define fn '{}': {e:?}", f.name)))?;
        self.module.clear_context(&mut ctx);
        Ok(())
    }

    fn get_or_assign_struct_field(&mut self, struct_name: &str, field: &str) -> usize {
        let entry = self.struct_fields.entry(struct_name.to_string()).or_default();
        if let Some(&idx) = entry.get(field) {
            return idx;
        }
        let next = entry.len();
        entry.insert(field.to_string(), next);
        next
    }

    fn lookup_field_offset_any(&self, field: &str, obj_ty: &JTy) -> Option<usize> {
        if let JTy::Struct(sname) = obj_ty {
            if let Some(map) = self.struct_fields.get(sname) {
                if let Some(&idx) = map.get(field) {
                    return Some(idx);
                }
            }
        }
        // Fallback: find unique struct with that field if type wasn't narrowed.
        for map in self.struct_fields.values() {
            if let Some(&idx) = map.get(field) {
                return Some(idx);
            }
        }
        None
    }

    fn lookup_field_type(&self, field: &str, obj_ty: &JTy) -> JTy {
        if let JTy::Struct(sname) = obj_ty {
            if let Some(map) = self.struct_field_types.get(sname) {
                if let Some(t) = map.get(field) {
                    return t.clone();
                }
            }
        }
        for map in self.struct_field_types.values() {
            if let Some(t) = map.get(field) {
                return t.clone();
            }
        }
        JTy::I64
    }

    fn get_or_assign_enum_tag(&mut self, enum_name: &str, variant: &str) -> i64 {
        let entry = self.enum_tags.entry(enum_name.to_string()).or_default();
        if let Some(&tag) = entry.get(variant) {
            return tag;
        }
        let next = entry.len() as i64;
        entry.insert(variant.to_string(), next);
        next
    }

    fn intern_str_data(&mut self, text: &str) -> Result<cranelift_module::DataId, JitError> {
        let name = format!("__isurus_str_{}", self.next_str_id);
        self.next_str_id += 1;
        let data_id = self
            .module
            .declare_data(&name, Linkage::Local, false, false)
            .map_err(|e| JitError::Compile(format!("declare str data: {e}")))?;
        let mut desc = DataDescription::new();
        desc.define(text.as_bytes().to_vec().into_boxed_slice());
        self.module
            .define_data(data_id, &desc)
            .map_err(|e| JitError::Compile(format!("define str data: {e}")))?;
        Ok(data_id)
    }
}

fn decl_rt(
    module: &mut JITModule,
    name: &str,
    params: &[ClType],
    ret: Option<ClType>,
) -> Result<FuncId, JitError> {
    let mut sig = module.make_signature();
    for &p in params {
        sig.params.push(AbiParam::new(p));
    }
    if let Some(r) = ret {
        sig.returns.push(AbiParam::new(r));
    }
    module
        .declare_function(name, Linkage::Import, &sig)
        .map_err(|e| JitError::Compile(format!("declare rt '{name}': {e}")))
}

struct FnCompiler<'a, 'b> {
    jit: &'a mut JitCompiler,
    builder: FunctionBuilder<'b>,
    vars: HashMap<String, (Variable, JTy)>,
    next_var: usize,
    ret_ty: JTy,
    loop_stack: Vec<(cranelift_codegen::ir::Block, cranelift_codegen::ir::Block)>,
    terminated: bool,
}

impl<'a, 'b> FnCompiler<'a, 'b> {
    fn declare_var(&mut self, name: &str, ty: JTy) -> Variable {
        let var = Variable::from_u32(self.next_var as u32);
        self.next_var += 1;
        self.builder.declare_var(var, ty.cl_type());
        self.vars.insert(name.to_string(), (var, ty));
        var
    }

    fn default_val(&mut self, ty: &JTy) -> ClVal {
        match ty {
            JTy::F64 => self.builder.ins().f64const(0.0),
            _ => self.builder.ins().iconst(types::I64, 0),
        }
    }

    fn call_rt(&mut self, id: FuncId, args: &[ClVal]) -> cranelift_codegen::ir::Inst {
        let fref = self.jit.module.declare_func_in_func(id, self.builder.func);
        self.builder.ins().call(fref, args)
    }

    fn coerce_to(&mut self, val: ClVal, from: &JTy, to: &JTy) -> ClVal {
        match (from, to) {
            (JTy::F64, JTy::F64) => val,
            (JTy::F64, JTy::I64 | JTy::U64) => self.builder.ins().fcvt_to_sint_sat(types::I64, val),
            (JTy::I64 | JTy::U64 | JTy::Bool, JTy::F64) => self.builder.ins().fcvt_from_sint(types::F64, val),
            _ => val,
        }
    }

    fn compile_stmt(&mut self, stmt: &YdirStmt) -> Result<(), JitError> {
        match stmt {
            YdirStmt::Let { name, ty, value, .. } => {
                let (val, val_ty) = self.compile_expr(value)?;
                let target_ty = if let Some(t) = ty {
                    JTy::from_name(t, &self.jit.struct_fields, &self.jit.enum_tags)
                } else {
                    val_ty.clone()
                };
                let final_val = self.coerce_to(val, &val_ty, &target_ty);
                let var = self.declare_var(name, target_ty);
                self.builder.def_var(var, final_val);
                Ok(())
            }
            YdirStmt::Assign { name, value } => {
                let (val, val_ty) = self.compile_expr(value)?;
                let (var, var_ty) = self
                    .vars
                    .get(name)
                    .cloned()
                    .ok_or_else(|| JitError::Unsupported(format!("assign to unknown var '{name}'")))?;
                let coerced = self.coerce_to(val, &val_ty, &var_ty);
                self.builder.def_var(var, coerced);
                Ok(())
            }
            YdirStmt::FieldAssign { object, fields, value } => {
                if fields.is_empty() {
                    return Err(JitError::Unsupported("empty field_assign path".to_string()));
                }
                let (val, val_ty) = self.compile_expr(value)?;
                let (var, mut cur_ty) = self
                    .vars
                    .get(object)
                    .cloned()
                    .ok_or_else(|| JitError::Unsupported(format!("field_assign on unknown var '{object}'")))?;
                let mut ptr = self.builder.use_var(var);
                for fname in &fields[..fields.len() - 1] {
                    let idx = self
                        .jit
                        .lookup_field_offset_any(fname, &cur_ty)
                        .ok_or_else(|| JitError::Unsupported(format!("unknown struct field '{fname}'")))?;
                    ptr = self
                        .builder
                        .ins()
                        .load(types::I64, MemFlags::new(), ptr, (idx * 8) as i32);
                    cur_ty = self.jit.lookup_field_type(fname, &cur_ty);
                }
                let last = fields.last().unwrap();
                let idx = self
                    .jit
                    .lookup_field_offset_any(last, &cur_ty)
                    .ok_or_else(|| JitError::Unsupported(format!("unknown struct field '{last}'")))?;
                let store_val = if matches!(val_ty, JTy::F64) {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), val)
                } else {
                    val
                };
                self.builder
                    .ins()
                    .store(MemFlags::new(), store_val, ptr, (idx * 8) as i32);
                Ok(())
            }
            YdirStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let (cond_val, _) = self.compile_expr(cond)?;
                let cond_bool = self.builder.ins().icmp_imm(IntCC::NotEqual, cond_val, 0);
                let then_bb = self.builder.create_block();
                let else_bb = self.builder.create_block();
                let merge_bb = self.builder.create_block();
                self.builder.ins().brif(cond_bool, then_bb, &[], else_bb, &[]);

                self.builder.switch_to_block(then_bb);
                self.builder.seal_block(then_bb);
                self.terminated = false;
                for s in then_body {
                    if self.terminated {
                        break;
                    }
                    self.compile_stmt(s)?;
                }
                let then_term = self.terminated;
                if !then_term {
                    self.builder.ins().jump(merge_bb, &[]);
                }

                self.builder.switch_to_block(else_bb);
                self.builder.seal_block(else_bb);
                self.terminated = false;
                for s in else_body {
                    if self.terminated {
                        break;
                    }
                    self.compile_stmt(s)?;
                }
                let else_term = self.terminated;
                if !else_term {
                    self.builder.ins().jump(merge_bb, &[]);
                }

                self.builder.switch_to_block(merge_bb);
                self.builder.seal_block(merge_bb);
                self.terminated = then_term && else_term;
                if self.terminated {
                    // Unreachable dummy merge block needs no live preds; leave terminated=true.
                    let def = self.default_val(&self.ret_ty.clone());
                    self.builder.ins().return_(&[def]);
                }
                Ok(())
            }
            YdirStmt::While { cond, body } => {
                let header_bb = self.builder.create_block();
                let body_bb = self.builder.create_block();
                let exit_bb = self.builder.create_block();

                self.builder.ins().jump(header_bb, &[]);
                self.builder.switch_to_block(header_bb);
                let (cond_val, _) = self.compile_expr(cond)?;
                let cond_bool = self.builder.ins().icmp_imm(IntCC::NotEqual, cond_val, 0);
                self.builder.ins().brif(cond_bool, body_bb, &[], exit_bb, &[]);

                self.loop_stack.push((header_bb, exit_bb));
                self.builder.switch_to_block(body_bb);
                self.builder.seal_block(body_bb);
                self.terminated = false;
                for s in body {
                    if self.terminated {
                        break;
                    }
                    self.compile_stmt(s)?;
                }
                if !self.terminated {
                    self.builder.ins().jump(header_bb, &[]);
                }
                self.loop_stack.pop();

                self.builder.seal_block(header_bb);
                self.builder.switch_to_block(exit_bb);
                self.builder.seal_block(exit_bb);
                self.terminated = false;
                Ok(())
            }
            YdirStmt::For { var, iter, body } => {
                let (iter_val, iter_ty) = self.compile_expr(iter)?;
                let elem_ty = match iter_ty {
                    JTy::Vec(inner) => *inner,
                    _ => JTy::I64,
                };
                let idx_name = format!("__for_idx_{}", self.next_var);
                let idx_var = self.declare_var(&idx_name, JTy::I64);
                let zero = self.builder.ins().iconst(types::I64, 0);
                self.builder.def_var(idx_var, zero);

                let len_inst = self.call_rt(self.jit.rt.vec_len, &[iter_val]);
                let len_val = self.builder.inst_results(len_inst)[0];

                let header_bb = self.builder.create_block();
                let body_bb = self.builder.create_block();
                let step_bb = self.builder.create_block();
                let exit_bb = self.builder.create_block();

                self.builder.ins().jump(header_bb, &[]);
                self.builder.switch_to_block(header_bb);
                let cur_idx = self.builder.use_var(idx_var);
                let cond = self.builder.ins().icmp(IntCC::SignedLessThan, cur_idx, len_val);
                self.builder.ins().brif(cond, body_bb, &[], exit_bb, &[]);

                self.loop_stack.push((step_bb, exit_bb));
                self.builder.switch_to_block(body_bb);
                self.builder.seal_block(body_bb);
                let elem_inst = self.call_rt(self.jit.rt.vec_get, &[iter_val, cur_idx]);
                let elem_raw = self.builder.inst_results(elem_inst)[0];
                let elem_val = if matches!(elem_ty, JTy::F64) {
                    self.builder.ins().bitcast(types::F64, MemFlags::new(), elem_raw)
                } else {
                    elem_raw
                };
                let loop_var = self.declare_var(var, elem_ty);
                self.builder.def_var(loop_var, elem_val);

                self.terminated = false;
                for s in body {
                    if self.terminated {
                        break;
                    }
                    self.compile_stmt(s)?;
                }
                if !self.terminated {
                    self.builder.ins().jump(step_bb, &[]);
                }
                self.loop_stack.pop();

                self.builder.switch_to_block(step_bb);
                self.builder.seal_block(step_bb);
                let ci = self.builder.use_var(idx_var);
                let one = self.builder.ins().iconst(types::I64, 1);
                let next_i = self.builder.ins().iadd(ci, one);
                self.builder.def_var(idx_var, next_i);
                self.builder.ins().jump(header_bb, &[]);

                self.builder.seal_block(header_bb);
                self.builder.switch_to_block(exit_bb);
                self.builder.seal_block(exit_bb);
                self.terminated = false;
                Ok(())
            }
            YdirStmt::Match { scrutinee, arms } => {
                let (scrut_val, scrut_ty) = self.compile_expr(scrutinee)?;
                let merge_bb = self.builder.create_block();

                for arm in arms {
                    let arm_bb = self.builder.create_block();
                    let next_bb = self.builder.create_block();
                    self.emit_pattern_test(scrut_val, &scrut_ty, &arm.pattern, arm_bb, next_bb)?;

                    self.builder.switch_to_block(arm_bb);
                    self.builder.seal_block(arm_bb);
                    self.emit_pattern_binding(scrut_val, &scrut_ty, &arm.pattern);
                    self.terminated = false;
                    for s in &arm.body {
                        if self.terminated {
                            break;
                        }
                        self.compile_stmt(s)?;
                    }
                    if !self.terminated {
                        self.builder.ins().jump(merge_bb, &[]);
                    }

                    self.builder.switch_to_block(next_bb);
                    self.builder.seal_block(next_bb);
                }

                // Fallthrough if no arm matched.
                self.builder.ins().jump(merge_bb, &[]);
                self.builder.switch_to_block(merge_bb);
                self.builder.seal_block(merge_bb);
                self.terminated = false;
                Ok(())
            }
            YdirStmt::Continue => {
                let (cont_bb, _) = self
                    .loop_stack
                    .last()
                    .copied()
                    .ok_or_else(|| JitError::Unsupported("continue outside loop".to_string()))?;
                self.builder.ins().jump(cont_bb, &[]);
                self.terminated = true;
                Ok(())
            }
            YdirStmt::Break => {
                let (_, exit_bb) = self
                    .loop_stack
                    .last()
                    .copied()
                    .ok_or_else(|| JitError::Unsupported("break outside loop".to_string()))?;
                self.builder.ins().jump(exit_bb, &[]);
                self.terminated = true;
                Ok(())
            }
            YdirStmt::Return { value } => {
                let ret_ty = self.ret_ty.clone();
                let v = match value {
                    Some(e) => {
                        let (val, val_ty) = self.compile_expr(e)?;
                        self.coerce_to(val, &val_ty, &ret_ty)
                    }
                    None => self.default_val(&ret_ty),
                };
                self.builder.ins().return_(&[v]);
                self.terminated = true;
                Ok(())
            }
            YdirStmt::Expr { value } => {
                let _ = self.compile_expr(value)?;
                Ok(())
            }
            YdirStmt::Unsupported => Err(JitError::Unsupported("unsupported statement op".to_string())),
        }
    }

    fn emit_pattern_test(
        &mut self,
        scrut_val: ClVal,
        _scrut_ty: &JTy,
        pat: &YdirPattern,
        arm_bb: cranelift_codegen::ir::Block,
        next_bb: cranelift_codegen::ir::Block,
    ) -> Result<(), JitError> {
        match pat {
            YdirPattern::Wildcard => {
                self.builder.ins().jump(arm_bb, &[]);
                Ok(())
            }
            YdirPattern::Int { value } => {
                let cmp = self.builder.ins().icmp_imm(IntCC::Equal, scrut_val, *value);
                self.builder.ins().brif(cmp, arm_bb, &[], next_bb, &[]);
                Ok(())
            }
            YdirPattern::OptSome { .. } | YdirPattern::ResOk { .. } => {
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), scrut_val, 0);
                let cmp = self.builder.ins().icmp_imm(IntCC::Equal, tag, 1);
                self.builder.ins().brif(cmp, arm_bb, &[], next_bb, &[]);
                Ok(())
            }
            YdirPattern::OptNone | YdirPattern::ResErr { .. } => {
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), scrut_val, 0);
                let cmp = self.builder.ins().icmp_imm(IntCC::Equal, tag, 0);
                self.builder.ins().brif(cmp, arm_bb, &[], next_bb, &[]);
                Ok(())
            }
            YdirPattern::EnumVariant {
                enum_name, variant, ..
            } => {
                let expected_tag = self.jit.get_or_assign_enum_tag(enum_name, variant);
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), scrut_val, 0);
                let cmp = self.builder.ins().icmp_imm(IntCC::Equal, tag, expected_tag);
                self.builder.ins().brif(cmp, arm_bb, &[], next_bb, &[]);
                Ok(())
            }
            YdirPattern::Unsupported => Err(JitError::Unsupported("unsupported match pattern".to_string())),
        }
    }

    fn emit_pattern_binding(&mut self, scrut_val: ClVal, scrut_ty: &JTy, pat: &YdirPattern) {
        let (binding, bty) = match pat {
            YdirPattern::OptSome { binding: Some(b) } => {
                let inner = match scrut_ty {
                    JTy::Opt(t) => (**t).clone(),
                    _ => JTy::I64,
                };
                (b.clone(), inner)
            }
            YdirPattern::ResOk { binding: Some(b) } => {
                let inner = match scrut_ty {
                    JTy::Res(ok, _) => (**ok).clone(),
                    _ => JTy::I64,
                };
                (b.clone(), inner)
            }
            YdirPattern::ResErr { binding: Some(b) } => {
                let inner = match scrut_ty {
                    JTy::Res(_, err) => (**err).clone(),
                    _ => JTy::Str,
                };
                (b.clone(), inner)
            }
            YdirPattern::EnumVariant {
                enum_name,
                variant,
                binding: Some(b),
            } => {
                let inner = self
                    .jit
                    .enum_payload_types
                    .get(enum_name)
                    .and_then(|m| m.get(variant))
                    .cloned()
                    .unwrap_or(JTy::I64);
                (b.clone(), inner)
            }
            _ => return,
        };
        let raw_payload = self.builder.ins().load(types::I64, MemFlags::new(), scrut_val, 8);
        let payload_val = if matches!(bty, JTy::F64) {
            self.builder.ins().bitcast(types::F64, MemFlags::new(), raw_payload)
        } else {
            raw_payload
        };
        let var = self.declare_var(&binding, bty);
        self.builder.def_var(var, payload_val);
    }

    fn emit_arith_trap(&mut self, cond: ClVal, code: i64) {
        let trap_bb = self.builder.create_block();
        let ok_bb = self.builder.create_block();
        self.builder.ins().brif(cond, trap_bb, &[], ok_bb, &[]);

        self.builder.switch_to_block(trap_bb);
        self.builder.seal_block(trap_bb);
        let c = self.builder.ins().iconst(types::I64, code);
        let _ = self.call_rt(self.jit.rt.arith_trap, &[c]);
        self.builder.ins().trap(cranelift_codegen::ir::TrapCode::user(106).unwrap());

        self.builder.switch_to_block(ok_bb);
        self.builder.seal_block(ok_bb);
    }

    fn compile_expr(&mut self, expr: &YdirExpr) -> Result<(ClVal, JTy), JitError> {
        match expr {
            YdirExpr::Int { value } => {
                Ok((self.builder.ins().iconst(types::I64, *value), JTy::I64))
            }
            YdirExpr::UInt { value } => {
                Ok((self.builder.ins().iconst(types::I64, *value as i64), JTy::U64))
            }
            YdirExpr::Float { value } => {
                let parsed = value
                    .parse::<f64>()
                    .map_err(|_| JitError::Unsupported(format!("invalid float '{value}'")))?;
                Ok((self.builder.ins().f64const(parsed), JTy::F64))
            }
            YdirExpr::Bool { value } => {
                Ok((self.builder.ins().iconst(types::I64, if *value { 1 } else { 0 }), JTy::Bool))
            }
            YdirExpr::Str { value } => {
                let data_id = self.jit.intern_str_data(value)?;
                let gv = self.jit.module.declare_data_in_func(data_id, self.builder.func);
                let ptr_ty = self.jit.module.target_config().pointer_type();
                let ptr = self.builder.ins().global_value(ptr_ty, gv);
                let len = self.builder.ins().iconst(types::I64, value.len() as i64);
                let inst = self.call_rt(self.jit.rt.str_from_utf8, &[ptr, len]);
                Ok((self.builder.inst_results(inst)[0], JTy::Str))
            }
            YdirExpr::Ident { name } => {
                let (var, ty) = self
                    .vars
                    .get(name)
                    .cloned()
                    .ok_or_else(|| JitError::Unsupported(format!("unknown ident '{name}'")))?;
                Ok((self.builder.use_var(var), ty))
            }
            YdirExpr::Unary { op, expr, elide_overflow } => {
                let (val, ty) = self.compile_expr(expr)?;
                match op.as_str() {
                    "-" => {
                        if matches!(ty, JTy::F64) {
                            Ok((self.builder.ins().fneg(val), JTy::F64))
                        } else {
                            if !*elide_overflow {
                                let is_min = self.builder.ins().icmp_imm(IntCC::Equal, val, i64::MIN);
                                self.emit_arith_trap(is_min, 6);
                            }
                            Ok((self.builder.ins().ineg(val), ty))
                        }
                    }
                    "!" => {
                        let is_zero = self.builder.ins().icmp_imm(IntCC::Equal, val, 0);
                        let res = self.builder.ins().uextend(types::I64, is_zero);
                        Ok((res, JTy::Bool))
                    }
                    "~" => Ok((self.builder.ins().bnot(val), ty)),
                    other => Err(JitError::Unsupported(format!("unary op '{other}'"))),
                }
            }
            YdirExpr::Binary { op, left, right, elide_overflow } => {
                // Short-circuit logical ops.
                if op == "&&" || op == "||" {
                    let (lv, _) = self.compile_expr(left)?;
                    let lbool = self.builder.ins().icmp_imm(IntCC::NotEqual, lv, 0);
                    let rhs_bb = self.builder.create_block();
                    let short_bb = self.builder.create_block();
                    let merge_bb = self.builder.create_block();
                    let res_var = self.declare_var(&format!("__logic_{}", self.next_var), JTy::Bool);
                    if op == "&&" {
                        self.builder.ins().brif(lbool, rhs_bb, &[], short_bb, &[]);
                    } else {
                        self.builder.ins().brif(lbool, short_bb, &[], rhs_bb, &[]);
                    }

                    self.builder.switch_to_block(short_bb);
                    self.builder.seal_block(short_bb);
                    let short_val = self.builder.ins().iconst(types::I64, if op == "&&" { 0 } else { 1 });
                    self.builder.def_var(res_var, short_val);
                    self.builder.ins().jump(merge_bb, &[]);

                    self.builder.switch_to_block(rhs_bb);
                    self.builder.seal_block(rhs_bb);
                    let (rv, _) = self.compile_expr(right)?;
                    let rbool = self.builder.ins().icmp_imm(IntCC::NotEqual, rv, 0);
                    let rval = self.builder.ins().uextend(types::I64, rbool);
                    self.builder.def_var(res_var, rval);
                    self.builder.ins().jump(merge_bb, &[]);

                    self.builder.switch_to_block(merge_bb);
                    self.builder.seal_block(merge_bb);
                    return Ok((self.builder.use_var(res_var), JTy::Bool));
                }

                let (lv, lt) = self.compile_expr(left)?;
                let (rv, rt) = self.compile_expr(right)?;

                // String concat & equality
                if matches!(lt, JTy::Str) && matches!(rt, JTy::Str) {
                    match op.as_str() {
                        "+" => {
                            let inst = self.call_rt(self.jit.rt.str_concat, &[lv, rv]);
                            return Ok((self.builder.inst_results(inst)[0], JTy::Str));
                        }
                        "==" => {
                            let inst = self.call_rt(self.jit.rt.str_eq, &[lv, rv]);
                            return Ok((self.builder.inst_results(inst)[0], JTy::Bool));
                        }
                        "!=" => {
                            let inst = self.call_rt(self.jit.rt.str_eq, &[lv, rv]);
                            let eq = self.builder.inst_results(inst)[0];
                            let ne = self.builder.ins().icmp_imm(IntCC::Equal, eq, 0);
                            return Ok((self.builder.ins().uextend(types::I64, ne), JTy::Bool));
                        }
                        _ => {}
                    }
                }

                // Float ops
                if matches!(lt, JTy::F64) || matches!(rt, JTy::F64) {
                    let lf = self.coerce_to(lv, &lt, &JTy::F64);
                    let rf = self.coerce_to(rv, &rt, &JTy::F64);
                    return match op.as_str() {
                        "+" => Ok((self.builder.ins().fadd(lf, rf), JTy::F64)),
                        "-" => Ok((self.builder.ins().fsub(lf, rf), JTy::F64)),
                        "*" => Ok((self.builder.ins().fmul(lf, rf), JTy::F64)),
                        "/" => Ok((self.builder.ins().fdiv(lf, rf), JTy::F64)),
                        "==" | "!=" | "<" | "<=" | ">" | ">=" => {
                            let cc = match op.as_str() {
                                "==" => FloatCC::Equal,
                                "!=" => FloatCC::NotEqual,
                                "<" => FloatCC::LessThan,
                                "<=" => FloatCC::LessThanOrEqual,
                                ">" => FloatCC::GreaterThan,
                                _ => FloatCC::GreaterThanOrEqual,
                            };
                            let b = self.builder.ins().fcmp(cc, lf, rf);
                            Ok((self.builder.ins().uextend(types::I64, b), JTy::Bool))
                        }
                        other => Err(JitError::Unsupported(format!("float binary op '{other}'"))),
                    };
                }

                let is_unsigned = matches!(lt, JTy::U64) && matches!(rt, JTy::U64);
                let res_ty = if is_unsigned { JTy::U64 } else { JTy::I64 };
                match op.as_str() {
                    "+" => {
                        if is_unsigned || *elide_overflow {
                            Ok((self.builder.ins().iadd(lv, rv), res_ty))
                        } else {
                            let (sum, ovf) = self.builder.ins().sadd_overflow(lv, rv);
                            self.emit_arith_trap(ovf, 0);
                            Ok((sum, res_ty))
                        }
                    }
                    "-" => {
                        if is_unsigned || *elide_overflow {
                            Ok((self.builder.ins().isub(lv, rv), res_ty))
                        } else {
                            let (diff, ovf) = self.builder.ins().ssub_overflow(lv, rv);
                            self.emit_arith_trap(ovf, 1);
                            Ok((diff, res_ty))
                        }
                    }
                    "*" => {
                        if is_unsigned || *elide_overflow {
                            Ok((self.builder.ins().imul(lv, rv), res_ty))
                        } else {
                            let (prod, ovf) = self.builder.ins().smul_overflow(lv, rv);
                            self.emit_arith_trap(ovf, 2);
                            Ok((prod, res_ty))
                        }
                    }
                    "/" => {
                        if !*elide_overflow {
                            let is_zero = self.builder.ins().icmp_imm(IntCC::Equal, rv, 0);
                            self.emit_arith_trap(is_zero, 3);
                        }
                        if is_unsigned {
                            Ok((self.builder.ins().udiv(lv, rv), res_ty))
                        } else {
                            if !*elide_overflow {
                                let is_min = self.builder.ins().icmp_imm(IntCC::Equal, lv, i64::MIN);
                                let is_neg1 = self.builder.ins().icmp_imm(IntCC::Equal, rv, -1);
                                let ovf = self.builder.ins().band(is_min, is_neg1);
                                self.emit_arith_trap(ovf, 5);
                            }
                            Ok((self.builder.ins().sdiv(lv, rv), res_ty))
                        }
                    }
                    "%" => {
                        if !*elide_overflow {
                            let is_zero = self.builder.ins().icmp_imm(IntCC::Equal, rv, 0);
                            self.emit_arith_trap(is_zero, 4);
                        }
                        if is_unsigned {
                            Ok((self.builder.ins().urem(lv, rv), res_ty))
                        } else {
                            Ok((self.builder.ins().srem(lv, rv), res_ty))
                        }
                    }
                    "==" | "!=" | "<" | "<=" | ">" | ">=" => {
                        let cc = match op.as_str() {
                            "==" => IntCC::Equal,
                            "!=" => IntCC::NotEqual,
                            "<" => {
                                if is_unsigned {
                                    IntCC::UnsignedLessThan
                                } else {
                                    IntCC::SignedLessThan
                                }
                            }
                            "<=" => {
                                if is_unsigned {
                                    IntCC::UnsignedLessThanOrEqual
                                } else {
                                    IntCC::SignedLessThanOrEqual
                                }
                            }
                            ">" => {
                                if is_unsigned {
                                    IntCC::UnsignedGreaterThan
                                } else {
                                    IntCC::SignedGreaterThan
                                }
                            }
                            _ => {
                                if is_unsigned {
                                    IntCC::UnsignedGreaterThanOrEqual
                                } else {
                                    IntCC::SignedGreaterThanOrEqual
                                }
                            }
                        };
                        let b = self.builder.ins().icmp(cc, lv, rv);
                        Ok((self.builder.ins().uextend(types::I64, b), JTy::Bool))
                    }
                    "&" => Ok((self.builder.ins().band(lv, rv), res_ty)),
                    "|" => Ok((self.builder.ins().bor(lv, rv), res_ty)),
                    "^" => Ok((self.builder.ins().bxor(lv, rv), res_ty)),
                    "<<" => Ok((self.builder.ins().ishl(lv, rv), res_ty)),
                    ">>" => {
                        if is_unsigned {
                            Ok((self.builder.ins().ushr(lv, rv), res_ty))
                        } else {
                            Ok((self.builder.ins().sshr(lv, rv), res_ty))
                        }
                    }
                    other => Err(JitError::Unsupported(format!("binary op '{other}'"))),
                }
            }
            YdirExpr::Call { callee, args } => self.compile_call(callee, args),
            YdirExpr::StructLit { name, fields } => {
                let count = fields.len().max(
                    self.jit
                        .struct_fields
                        .get(name)
                        .map(|m| m.len())
                        .unwrap_or(0),
                );
                let count_val = self.builder.ins().iconst(types::I64, count as i64);
                let alloc_inst = self.call_rt(self.jit.rt.struct_alloc, &[count_val]);
                let ptr = self.builder.inst_results(alloc_inst)[0];
                for f in fields {
                    let idx = self.jit.get_or_assign_struct_field(name, &f.name);
                    let (v, vty) = self.compile_expr(&f.value)?;
                    let sv = if matches!(vty, JTy::F64) {
                        self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                    } else {
                        v
                    };
                    self.builder
                        .ins()
                        .store(MemFlags::new(), sv, ptr, (idx * 8) as i32);
                }
                Ok((ptr, JTy::Struct(name.clone())))
            }
            YdirExpr::EnumLit {
                enum_name,
                variant,
                payload,
            } => {
                let tag = self.jit.get_or_assign_enum_tag(enum_name, variant);
                let tag_val = self.builder.ins().iconst(types::I64, tag);
                let payload_val = match payload {
                    Some(p) => {
                        let (v, vty) = self.compile_expr(p)?;
                        if matches!(vty, JTy::F64) {
                            self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                        } else {
                            v
                        }
                    }
                    None => self.builder.ins().iconst(types::I64, 0),
                };
                let inst = self.call_rt(self.jit.rt.enum_alloc, &[tag_val, payload_val]);
                Ok((self.builder.inst_results(inst)[0], JTy::Enum(enum_name.clone())))
            }
            YdirExpr::Field { object, field } => {
                let (ptr, obj_ty) = self.compile_expr(object)?;
                let idx = self
                    .jit
                    .lookup_field_offset_any(field, &obj_ty)
                    .ok_or_else(|| JitError::Unsupported(format!("unknown struct field '{field}'")))?;
                let fty = self.jit.lookup_field_type(field, &obj_ty);
                let raw = self
                    .builder
                    .ins()
                    .load(types::I64, MemFlags::new(), ptr, (idx * 8) as i32);
                let val = if matches!(fty, JTy::F64) {
                    self.builder.ins().bitcast(types::F64, MemFlags::new(), raw)
                } else {
                    raw
                };
                Ok((val, fty))
            }
            YdirExpr::VecLit { elems } => {
                let inst = self.call_rt(self.jit.rt.vec_new, &[]);
                let vec_ptr = self.builder.inst_results(inst)[0];
                let mut elem_ty = JTy::I64;
                for (i, e) in elems.iter().enumerate() {
                    let (v, vty) = self.compile_expr(e)?;
                    if i == 0 {
                        elem_ty = vty.clone();
                    }
                    let sv = if matches!(vty, JTy::F64) {
                        self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                    } else {
                        v
                    };
                    let _ = self.call_rt(self.jit.rt.vec_push, &[vec_ptr, sv]);
                }
                Ok((vec_ptr, JTy::Vec(Box::new(elem_ty))))
            }
            YdirExpr::MapLit => {
                let inst = self.call_rt(self.jit.rt.map_new, &[]);
                let map_ptr = self.builder.inst_results(inst)[0];
                Ok((map_ptr, JTy::Map(Box::new(JTy::Str), Box::new(JTy::I64))))
            }
            YdirExpr::Index { object, index, elide_bounds } => {
                let (obj, obj_ty) = self.compile_expr(object)?;
                let (idx, idx_ty) = self.compile_expr(index)?;
                match obj_ty {
                    JTy::Map(_, val_ty) => {
                        let inst = if matches!(idx_ty, JTy::Str) {
                            self.call_rt(self.jit.rt.map_get_str, &[obj, idx])
                        } else {
                            self.call_rt(self.jit.rt.map_get_i64, &[obj, idx])
                        };
                        Ok((self.builder.inst_results(inst)[0], JTy::Opt(val_ty)))
                    }
                    JTy::Vec(elem_ty) => {
                        let get_fn = if *elide_bounds {
                            self.jit.rt.vec_get_unchecked
                        } else {
                            self.jit.rt.vec_get
                        };
                        let inst = self.call_rt(get_fn, &[obj, idx]);
                        let raw = self.builder.inst_results(inst)[0];
                        let val = if matches!(*elem_ty, JTy::F64) {
                            self.builder.ins().bitcast(types::F64, MemFlags::new(), raw)
                        } else {
                            raw
                        };
                        Ok((val, *elem_ty))
                    }
                    _ => {
                        let get_fn = if *elide_bounds {
                            self.jit.rt.vec_get_unchecked
                        } else {
                            self.jit.rt.vec_get
                        };
                        let inst = self.call_rt(get_fn, &[obj, idx]);
                        Ok((self.builder.inst_results(inst)[0], JTy::I64))
                    }
                }
            }
            YdirExpr::MethodCall {
                receiver,
                method,
                args,
            } => self.compile_method_call(receiver, method, args),
            YdirExpr::OptSome { value } => {
                let (v, vty) = self.compile_expr(value)?;
                let sv = if matches!(vty, JTy::F64) {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                let tag = self.builder.ins().iconst(types::I64, 1);
                let inst = self.call_rt(self.jit.rt.enum_alloc, &[tag, sv]);
                Ok((self.builder.inst_results(inst)[0], JTy::Opt(Box::new(vty))))
            }
            YdirExpr::OptNone => {
                let tag = self.builder.ins().iconst(types::I64, 0);
                let zero = self.builder.ins().iconst(types::I64, 0);
                let inst = self.call_rt(self.jit.rt.enum_alloc, &[tag, zero]);
                Ok((self.builder.inst_results(inst)[0], JTy::Opt(Box::new(JTy::I64))))
            }
            YdirExpr::ResOk { value } => {
                let (v, vty) = self.compile_expr(value)?;
                let sv = if matches!(vty, JTy::F64) {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                let tag = self.builder.ins().iconst(types::I64, 1);
                let inst = self.call_rt(self.jit.rt.enum_alloc, &[tag, sv]);
                Ok((
                    self.builder.inst_results(inst)[0],
                    JTy::Res(Box::new(vty), Box::new(JTy::Str)),
                ))
            }
            YdirExpr::ResErr { value } => {
                let (v, vty) = self.compile_expr(value)?;
                let sv = if matches!(vty, JTy::F64) {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                let tag = self.builder.ins().iconst(types::I64, 0);
                let inst = self.call_rt(self.jit.rt.enum_alloc, &[tag, sv]);
                Ok((
                    self.builder.inst_results(inst)[0],
                    JTy::Res(Box::new(JTy::I64), Box::new(vty)),
                ))
            }
            YdirExpr::Try { expr } => {
                let (res_ptr, res_ty) = self.compile_expr(expr)?;
                let ok_ty = match res_ty {
                    JTy::Res(ok, _) => *ok,
                    JTy::Opt(inner) => *inner,
                    _ => JTy::I64,
                };
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), res_ptr, 0);
                let is_err = self.builder.ins().icmp_imm(IntCC::Equal, tag, 0);
                let err_bb = self.builder.create_block();
                let ok_bb = self.builder.create_block();
                self.builder.ins().brif(is_err, err_bb, &[], ok_bb, &[]);

                self.builder.switch_to_block(err_bb);
                self.builder.seal_block(err_bb);
                self.builder.ins().return_(&[res_ptr]);

                self.builder.switch_to_block(ok_bb);
                self.builder.seal_block(ok_bb);
                let raw = self.builder.ins().load(types::I64, MemFlags::new(), res_ptr, 8);
                let val = if matches!(ok_ty, JTy::F64) {
                    self.builder.ins().bitcast(types::F64, MemFlags::new(), raw)
                } else {
                    raw
                };
                Ok((val, ok_ty))
            }
            YdirExpr::MatchExpr { scrutinee, arms } => {
                let (scrut_val, scrut_ty) = self.compile_expr(scrutinee)?;
                let merge_bb = self.builder.create_block();
                let res_var_name = format!("__match_res_{}", self.next_var);
                let mut res_ty = JTy::I64;
                let mut res_var: Option<Variable> = None;

                for arm in arms {
                    let arm_bb = self.builder.create_block();
                    let next_bb = self.builder.create_block();
                    self.emit_pattern_test(scrut_val, &scrut_ty, &arm.pattern, arm_bb, next_bb)?;

                    self.builder.switch_to_block(arm_bb);
                    self.builder.seal_block(arm_bb);
                    self.emit_pattern_binding(scrut_val, &scrut_ty, &arm.pattern);
                    let (v, vty) = self.compile_expr(&arm.expr)?;
                    let rv = match res_var {
                        Some(existing) => existing,
                        None => {
                            res_ty = vty.clone();
                            let nv = self.declare_var(&res_var_name, res_ty.clone());
                            res_var = Some(nv);
                            nv
                        }
                    };
                    let cv = self.coerce_to(v, &vty, &res_ty);
                    self.builder.def_var(rv, cv);
                    self.builder.ins().jump(merge_bb, &[]);

                    self.builder.switch_to_block(next_bb);
                    self.builder.seal_block(next_bb);
                }

                // Default fallthrough
                let rv = match res_var {
                    Some(existing) => existing,
                    None => self.declare_var(&res_var_name, JTy::I64),
                };
                let def = self.default_val(&res_ty);
                self.builder.def_var(rv, def);
                self.builder.ins().jump(merge_bb, &[]);

                self.builder.switch_to_block(merge_bb);
                self.builder.seal_block(merge_bb);
                Ok((self.builder.use_var(rv), res_ty))
            }
            YdirExpr::Unsupported => Err(JitError::Unsupported("unsupported expression kind".to_string())),
        }
    }

    fn compile_call(&mut self, callee: &str, args: &[YdirExpr]) -> Result<(ClVal, JTy), JitError> {
        // User functions take precedence over builtins.
        if let Some((func_id, param_tys, ret_ty)) = self.jit.user_fns.get(callee).cloned() {
            if args.len() != param_tys.len() {
                return Err(JitError::Unsupported(format!(
                    "fn '{callee}' expects {} arg(s), got {}",
                    param_tys.len(),
                    args.len()
                )));
            }
            let mut compiled_args = Vec::with_capacity(args.len());
            for (i, a) in args.iter().enumerate() {
                let (v, vty) = self.compile_expr(a)?;
                compiled_args.push(self.coerce_to(v, &vty, &param_tys[i]));
            }
            let inst = self.call_rt(func_id, &compiled_args);
            return Ok((self.builder.inst_results(inst)[0], ret_ty));
        }

        match callee {
            "println" => {
                if args.len() != 1 {
                    return Err(JitError::Unsupported("println expects 1 arg".to_string()));
                }
                let (v, vty) = self.compile_expr(&args[0])?;
                match vty {
                    JTy::Str => { let _ = self.call_rt(self.jit.rt.println_str, &[v]); }
                    JTy::I64 => { let _ = self.call_rt(self.jit.rt.print_i64, &[v]); }
                    JTy::U64 => { let _ = self.call_rt(self.jit.rt.print_u64, &[v]); }
                    JTy::F64 => { let _ = self.call_rt(self.jit.rt.print_f64, &[v]); }
                    JTy::Bool => { let _ = self.call_rt(self.jit.rt.print_bool, &[v]); }
                    _ => { let _ = self.call_rt(self.jit.rt.print_i64, &[v]); }
                }
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "print" => {
                if args.len() != 1 {
                    return Err(JitError::Unsupported("print expects 1 arg".to_string()));
                }
                let (v, vty) = self.compile_expr(&args[0])?;
                let s = match vty {
                    JTy::Str => v,
                    JTy::I64 | JTy::U64 => {
                        let inst = self.call_rt(self.jit.rt.i64_to_str, &[v]);
                        self.builder.inst_results(inst)[0]
                    }
                    JTy::F64 => {
                        let inst = self.call_rt(self.jit.rt.f64_to_str, &[v]);
                        self.builder.inst_results(inst)[0]
                    }
                    JTy::Bool => {
                        let inst = self.call_rt(self.jit.rt.bool_to_str, &[v]);
                        self.builder.inst_results(inst)[0]
                    }
                    _ => {
                        let inst = self.call_rt(self.jit.rt.i64_to_str, &[v]);
                        self.builder.inst_results(inst)[0]
                    }
                };
                let _ = self.call_rt(self.jit.rt.println_str, &[s]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "print_i64" => {
                let (v, _) = self.compile_expr(&args[0])?;
                let _ = self.call_rt(self.jit.rt.print_i64, &[v]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "print_u64" => {
                let (v, _) = self.compile_expr(&args[0])?;
                let _ = self.call_rt(self.jit.rt.print_u64, &[v]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "print_f64" => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let fv = self.coerce_to(v, &vty, &JTy::F64);
                let _ = self.call_rt(self.jit.rt.print_f64, &[fv]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "print_bool" => {
                let (v, _) = self.compile_expr(&args[0])?;
                let _ = self.call_rt(self.jit.rt.print_bool, &[v]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "assert" => {
                let (v, _) = self.compile_expr(&args[0])?;
                let _ = self.call_rt(self.jit.rt.assert_fn, &[v]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "assert_eq" => {
                let (a, aty) = self.compile_expr(&args[0])?;
                let (b, _bty) = self.compile_expr(&args[1])?;
                if matches!(aty, JTy::Str) {
                    let _ = self.call_rt(self.jit.rt.assert_eq_str, &[a, b]);
                } else {
                    let _ = self.call_rt(self.jit.rt.assert_eq_i64, &[a, b]);
                }
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            "str_len" | "len" => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let inst = match vty {
                    JTy::Vec(_) => self.call_rt(self.jit.rt.vec_len, &[v]),
                    JTy::Map(_, _) => self.call_rt(self.jit.rt.map_len, &[v]),
                    _ => self.call_rt(self.jit.rt.str_len, &[v]),
                };
                Ok((self.builder.inst_results(inst)[0], JTy::I64))
            }
            "str_concat" => {
                let (a, _) = self.compile_expr(&args[0])?;
                let (b, _) = self.compile_expr(&args[1])?;
                let inst = self.call_rt(self.jit.rt.str_concat, &[a, b]);
                Ok((self.builder.inst_results(inst)[0], JTy::Str))
            }
            "str_contains" => {
                let (h, _) = self.compile_expr(&args[0])?;
                let (n, _) = self.compile_expr(&args[1])?;
                let inst = self.call_rt(self.jit.rt.str_contains, &[h, n]);
                Ok((self.builder.inst_results(inst)[0], JTy::Bool))
            }
            "str_eq" => {
                let (a, _) = self.compile_expr(&args[0])?;
                let (b, _) = self.compile_expr(&args[1])?;
                let inst = self.call_rt(self.jit.rt.str_eq, &[a, b]);
                Ok((self.builder.inst_results(inst)[0], JTy::Bool))
            }
            "i64_to_str" | "u64_to_str" => {
                let (v, _) = self.compile_expr(&args[0])?;
                let inst = self.call_rt(self.jit.rt.i64_to_str, &[v]);
                Ok((self.builder.inst_results(inst)[0], JTy::Str))
            }
            "f64_to_str" => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let fv = self.coerce_to(v, &vty, &JTy::F64);
                let inst = self.call_rt(self.jit.rt.f64_to_str, &[fv]);
                Ok((self.builder.inst_results(inst)[0], JTy::Str))
            }
            "bool_to_str" => {
                let (v, _) = self.compile_expr(&args[0])?;
                let inst = self.call_rt(self.jit.rt.bool_to_str, &[v]);
                Ok((self.builder.inst_results(inst)[0], JTy::Str))
            }
            "i64_to_f64" => {
                let (v, _) = self.compile_expr(&args[0])?;
                Ok((self.builder.ins().fcvt_from_sint(types::F64, v), JTy::F64))
            }
            "f64_to_i64" => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let fv = self.coerce_to(v, &vty, &JTy::F64);
                Ok((self.builder.ins().fcvt_to_sint_sat(types::I64, fv), JTy::I64))
            }
            "wrapping_add" => {
                let (a, _) = self.compile_expr(&args[0])?;
                let (b, _) = self.compile_expr(&args[1])?;
                Ok((self.builder.ins().iadd(a, b), JTy::I64))
            }
            "wrapping_sub" => {
                let (a, _) = self.compile_expr(&args[0])?;
                let (b, _) = self.compile_expr(&args[1])?;
                Ok((self.builder.ins().isub(a, b), JTy::I64))
            }
            "wrapping_mul" => {
                let (a, _) = self.compile_expr(&args[0])?;
                let (b, _) = self.compile_expr(&args[1])?;
                Ok((self.builder.ins().imul(a, b), JTy::I64))
            }
            "abs" => {
                let (a, ty) = self.compile_expr(&args[0])?;
                if matches!(ty, JTy::F64) {
                    Ok((self.builder.ins().fabs(a), JTy::F64))
                } else {
                    let is_neg = self.builder.ins().icmp_imm(IntCC::SignedLessThan, a, 0);
                    let neg = self.builder.ins().ineg(a);
                    Ok((self.builder.ins().select(is_neg, neg, a), JTy::I64))
                }
            }
            "min" => {
                let (a, ty) = self.compile_expr(&args[0])?;
                let (b, _) = self.compile_expr(&args[1])?;
                if matches!(ty, JTy::F64) {
                    Ok((self.builder.ins().fmin(a, b), JTy::F64))
                } else {
                    let lt = self.builder.ins().icmp(IntCC::SignedLessThan, a, b);
                    Ok((self.builder.ins().select(lt, a, b), JTy::I64))
                }
            }
            "max" => {
                let (a, ty) = self.compile_expr(&args[0])?;
                let (b, _) = self.compile_expr(&args[1])?;
                if matches!(ty, JTy::F64) {
                    Ok((self.builder.ins().fmax(a, b), JTy::F64))
                } else {
                    let gt = self.builder.ins().icmp(IntCC::SignedGreaterThan, a, b);
                    Ok((self.builder.ins().select(gt, a, b), JTy::I64))
                }
            }
            "sqrt" => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let fv = self.coerce_to(v, &vty, &JTy::F64);
                Ok((self.builder.ins().sqrt(fv), JTy::F64))
            }
            "floor" => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let fv = self.coerce_to(v, &vty, &JTy::F64);
                Ok((self.builder.ins().floor(fv), JTy::F64))
            }
            "ceil" => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let fv = self.coerce_to(v, &vty, &JTy::F64);
                Ok((self.builder.ins().ceil(fv), JTy::F64))
            }
            "vec_new" => {
                let inst = self.call_rt(self.jit.rt.vec_new, &[]);
                Ok((self.builder.inst_results(inst)[0], JTy::Vec(Box::new(JTy::I64))))
            }
            "map_new" => {
                let inst = self.call_rt(self.jit.rt.map_new, &[]);
                Ok((
                    self.builder.inst_results(inst)[0],
                    JTy::Map(Box::new(JTy::Str), Box::new(JTy::I64)),
                ))
            }
            other => Err(JitError::Unsupported(format!("unsupported call/builtin '{other}'"))),
        }
    }

    // Containers are values. Copy before writing and rebind only the receiver.
    // Nested container handles can be shared because their writes do the same.
    fn copy_mutation_receiver(
        &mut self,
        receiver: &YdirExpr,
        value: ClVal,
        copy: FuncId,
    ) -> Result<ClVal, JitError> {
        let YdirExpr::Ident { name } = receiver else {
            return Err(JitError::Unsupported("container mutation needs a local receiver".into()));
        };
        let (var, _) = self.vars.get(name).ok_or_else(|| {
            JitError::Unsupported(format!("unknown container receiver '{name}'"))
        })?;
        let var = *var;
        let inst = self.call_rt(copy, &[value]);
        let copied = self.builder.inst_results(inst)[0];
        self.builder.def_var(var, copied);
        Ok(copied)
    }

    fn compile_method_call(
        &mut self,
        receiver: &YdirExpr,
        method: &str,
        args: &[YdirExpr],
    ) -> Result<(ClVal, JTy), JitError> {
        let (recv, recv_ty) = self.compile_expr(receiver)?;
        match (&recv_ty, method) {
            (JTy::Vec(_), "push") => {
                let (v, vty) = self.compile_expr(&args[0])?;
                let sv = if matches!(vty, JTy::F64) {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                let recv = self.copy_mutation_receiver(receiver, recv, self.jit.rt.vec_clone)?;
                let _ = self.call_rt(self.jit.rt.vec_push, &[recv, sv]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            (JTy::Vec(inner), "pop") => {
                let recv = self.copy_mutation_receiver(receiver, recv, self.jit.rt.vec_clone)?;
                let inst = self.call_rt(self.jit.rt.vec_pop, &[recv]);
                Ok((self.builder.inst_results(inst)[0], JTy::Opt(inner.clone())))
            }
            (JTy::Vec(inner), "get") => {
                let (i, _) = self.compile_expr(&args[0])?;
                let inst = self.call_rt(self.jit.rt.vec_get, &[recv, i]);
                let raw = self.builder.inst_results(inst)[0];
                let val = if matches!(**inner, JTy::F64) {
                    self.builder.ins().bitcast(types::F64, MemFlags::new(), raw)
                } else {
                    raw
                };
                Ok((val, (**inner).clone()))
            }
            (JTy::Vec(_), "set") => {
                let (i, _) = self.compile_expr(&args[0])?;
                let (v, vty) = self.compile_expr(&args[1])?;
                let sv = if matches!(vty, JTy::F64) {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                let recv = self.copy_mutation_receiver(receiver, recv, self.jit.rt.vec_clone)?;
                let _ = self.call_rt(self.jit.rt.vec_set, &[recv, i, sv]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            (JTy::Vec(_), "len") => {
                let inst = self.call_rt(self.jit.rt.vec_len, &[recv]);
                Ok((self.builder.inst_results(inst)[0], JTy::I64))
            }
            (JTy::Vec(_), "is_empty") => {
                let inst = self.call_rt(self.jit.rt.vec_len, &[recv]);
                let len = self.builder.inst_results(inst)[0];
                let z = self.builder.ins().icmp_imm(IntCC::Equal, len, 0);
                Ok((self.builder.ins().uextend(types::I64, z), JTy::Bool))
            }
            (JTy::Vec(_), "clear") => {
                let recv = self.copy_mutation_receiver(receiver, recv, self.jit.rt.vec_clone)?;
                let _ = self.call_rt(self.jit.rt.vec_clear, &[recv]);
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            (JTy::Map(_, _), "set" | "insert") => {
                let (k, kty) = self.compile_expr(&args[0])?;
                let (v, vty) = self.compile_expr(&args[1])?;
                let sv = if matches!(vty, JTy::F64) {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                let recv = self.copy_mutation_receiver(receiver, recv, self.jit.rt.map_clone)?;
                if matches!(kty, JTy::Str) {
                    let _ = self.call_rt(self.jit.rt.map_set_str, &[recv, k, sv]);
                } else {
                    let _ = self.call_rt(self.jit.rt.map_set_i64, &[recv, k, sv]);
                }
                Ok((self.builder.ins().iconst(types::I64, 0), JTy::Unit))
            }
            (JTy::Map(_, val_ty), "get") => {
                let (k, kty) = self.compile_expr(&args[0])?;
                let inst = if matches!(kty, JTy::Str) {
                    self.call_rt(self.jit.rt.map_get_str, &[recv, k])
                } else {
                    self.call_rt(self.jit.rt.map_get_i64, &[recv, k])
                };
                Ok((self.builder.inst_results(inst)[0], JTy::Opt(val_ty.clone())))
            }
            (JTy::Map(_, _), "has" | "contains_key") => {
                let (k, kty) = self.compile_expr(&args[0])?;
                let inst = if matches!(kty, JTy::Str) {
                    self.call_rt(self.jit.rt.map_has_str, &[recv, k])
                } else {
                    self.call_rt(self.jit.rt.map_has_i64, &[recv, k])
                };
                Ok((self.builder.inst_results(inst)[0], JTy::Bool))
            }
            (JTy::Map(_, val_ty), "remove") => {
                let (k, kty) = self.compile_expr(&args[0])?;
                if kty != JTy::Str {
                    return Err(JitError::Unsupported("map.remove needs a string key in JIT".into()));
                }
                let recv = self.copy_mutation_receiver(receiver, recv, self.jit.rt.map_clone)?;
                let inst = self.call_rt(self.jit.rt.map_remove_str, &[recv, k]);
                Ok((self.builder.inst_results(inst)[0], JTy::Opt(val_ty.clone())))
            }
            (JTy::Map(_, _), "len") => {
                let inst = self.call_rt(self.jit.rt.map_len, &[recv]);
                Ok((self.builder.inst_results(inst)[0], JTy::I64))
            }
            (JTy::Map(_, _), "is_empty") => {
                let inst = self.call_rt(self.jit.rt.map_len, &[recv]);
                let len = self.builder.inst_results(inst)[0];
                let z = self.builder.ins().icmp_imm(IntCC::Equal, len, 0);
                Ok((self.builder.ins().uextend(types::I64, z), JTy::Bool))
            }
            (JTy::Str, "len") => {
                let inst = self.call_rt(self.jit.rt.str_len, &[recv]);
                Ok((self.builder.inst_results(inst)[0], JTy::I64))
            }
            (JTy::Str, "is_empty") => {
                let inst = self.call_rt(self.jit.rt.str_len, &[recv]);
                let len = self.builder.inst_results(inst)[0];
                let z = self.builder.ins().icmp_imm(IntCC::Equal, len, 0);
                Ok((self.builder.ins().uextend(types::I64, z), JTy::Bool))
            }
            (JTy::Str, "contains") => {
                let (n, _) = self.compile_expr(&args[0])?;
                let inst = self.call_rt(self.jit.rt.str_contains, &[recv, n]);
                Ok((self.builder.inst_results(inst)[0], JTy::Bool))
            }
            (JTy::Opt(_), "is_some") => {
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), recv, 0);
                let c = self.builder.ins().icmp_imm(IntCC::Equal, tag, 1);
                Ok((self.builder.ins().uextend(types::I64, c), JTy::Bool))
            }
            (JTy::Opt(_), "is_none") => {
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), recv, 0);
                let c = self.builder.ins().icmp_imm(IntCC::Equal, tag, 0);
                Ok((self.builder.ins().uextend(types::I64, c), JTy::Bool))
            }
            (JTy::Res(_, _), "is_ok") => {
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), recv, 0);
                let c = self.builder.ins().icmp_imm(IntCC::Equal, tag, 1);
                Ok((self.builder.ins().uextend(types::I64, c), JTy::Bool))
            }
            (JTy::Res(_, _), "is_err") => {
                let tag = self.builder.ins().load(types::I64, MemFlags::new(), recv, 0);
                let c = self.builder.ins().icmp_imm(IntCC::Equal, tag, 0);
                Ok((self.builder.ins().uextend(types::I64, c), JTy::Bool))
            }
            _ => Err(JitError::Unsupported(format!(
                "unsupported method '{method}' on {:?}",
                recv_ty
            ))),
        }
    }
}

/// Compile and execute `entry` via real Cranelift native JIT machine code.
pub fn jit_run_module(ydir: &YdirModule, entry: &str) -> Result<i64, JitError> {
    let mut compiler = JitCompiler::new(ydir)?;
    compiler.declare_user_functions(&ydir.functions)?;
    for f in &ydir.functions {
        compiler.compile_function(f)?;
    }
    compiler
        .module
        .finalize_definitions()
        .map_err(|e| JitError::Compile(format!("finalize_definitions: {e}")))?;

    let (entry_id, param_tys, ret_ty) = compiler
        .user_fns
        .get(entry)
        .cloned()
        .ok_or_else(|| JitError::Unsupported(format!("entry function '{entry}' not found")))?;
    if !param_tys.is_empty() {
        return Err(JitError::Unsupported(format!(
            "entry function '{entry}' expects {} params",
            param_tys.len()
        )));
    }
    let code_ptr = compiler.module.get_finalized_function(entry_id);
    if std::env::var_os("ISURUS_JIT_VERIFY").is_some() {
        eprintln!("isurus-cranelift: executing native JIT");
    }
    if matches!(ret_ty, JTy::F64) {
        let f: extern "C" fn() -> f64 = unsafe { std::mem::transmute(code_ptr) };
        Ok(f() as i64)
    } else {
        let f: extern "C" fn() -> i64 = unsafe { std::mem::transmute(code_ptr) };
        Ok(f())
    }
}

/// Compile and execute `entry` via Cranelift JIT, capturing `print`/`println` output.
#[allow(dead_code)]
pub fn jit_run_module_captured(ydir: &YdirModule, entry: &str) -> Result<(i64, String), JitError> {
    rt::begin_output_capture();
    let res = jit_run_module(ydir, entry);
    let out = rt::end_output_capture().unwrap_or_default();
    res.map(|v| (v, out))
}
