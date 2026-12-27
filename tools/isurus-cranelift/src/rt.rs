//! `extern "C"` runtime shim symbols for `cranelift-jit`.
//!
//! Per `docs/superpowers/specs/2026-12-23-cranelift-backend-design.md`, these
//! symbols cover RC allocation/decrement, struct/enum/opt/res layouts,
//! vec/map/str heap helpers, basic I/O, assertions, and trap exit paths.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::CStr;
use std::io::Write;
use std::os::raw::{c_char, c_void};

/// Contract / assertion failure exit code defined by Isurus runtime semantics.
pub const CONTRACT_TRAP_EXIT_CODE: i32 = 101;

/// Out-of-bounds index trap exit code matching C99 runtime semantics.
pub const BOUNDS_TRAP_EXIT_CODE: i32 = 102;

/// Checked arithmetic / division-by-zero trap exit code matching C99 runtime semantics.
pub const ARITH_TRAP_EXIT_CODE: i32 = 106;

thread_local! {
    static CAPTURE_OUT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

pub fn begin_output_capture() {
    CAPTURE_OUT.with(|c| {
        *c.borrow_mut() = Some(Vec::new());
    });
}

pub fn end_output_capture() -> Option<String> {
    CAPTURE_OUT.with(|c| {
        c.borrow_mut()
            .take()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    })
}

fn emit_line(line: &str) {
    let captured = CAPTURE_OUT.with(|c| {
        if let Some(buf) = c.borrow_mut().as_mut() {
            let _ = writeln!(buf, "{line}");
            true
        } else {
            false
        }
    });
    if !captured {
        println!("{line}");
    }
}

fn emit_str(text: &str) {
    let captured = CAPTURE_OUT.with(|c| {
        if let Some(buf) = c.borrow_mut().as_mut() {
            let _ = write!(buf, "{text}");
            true
        } else {
            false
        }
    });
    if !captured {
        print!("{text}");
    }
}

/// Allocate a reference-counted buffer of `size` bytes (zeroed).
#[no_mangle]
pub extern "C" fn isurus_rt_rc_alloc(size: usize) -> *mut c_void {
    if size == 0 {
        return std::ptr::null_mut();
    }
    let mut buf = vec![0u8; size].into_boxed_slice();
    let ptr = buf.as_mut_ptr() as *mut c_void;
    std::mem::forget(buf);
    ptr
}

/// Decrement reference count and free if zero (stub no-op for dev JIT).
#[no_mangle]
pub extern "C" fn isurus_rt_rc_dec(_ptr: *mut c_void) {}

/// Allocate a zeroed struct buffer holding `field_count` 8-byte slots.
#[no_mangle]
pub extern "C" fn isurus_rt_struct_alloc(field_count: i64) -> i64 {
    let count = field_count.max(1) as usize;
    let buf = vec![0i64; count].into_boxed_slice();
    let ptr = Box::into_raw(buf) as *mut i64;
    ptr as i64
}

/// Allocate a 16-byte tagged union cell: `[tag: i64, payload: i64]`.
#[no_mangle]
pub extern "C" fn isurus_rt_enum_alloc(tag: i64, payload: i64) -> i64 {
    let cell = Box::new([tag, payload]);
    Box::into_raw(cell) as i64
}

/// Construct a heap string from raw UTF-8 pointer + length.
///
/// # Safety
/// `ptr` must be valid for `len` bytes of UTF-8 (or `len <= 0`).
#[no_mangle]
pub unsafe extern "C" fn isurus_rt_str_from_utf8(ptr: *const u8, len: i64) -> i64 {
    let s = if ptr.is_null() || len <= 0 {
        String::new()
    } else {
        let slice = std::slice::from_raw_parts(ptr, len as usize);
        String::from_utf8_lossy(slice).into_owned()
    };
    Box::into_raw(Box::new(s)) as i64
}

/// Helper to read a `&str` from a `isurus_rt_str_*` handle (`i64`).
///
/// # Safety
/// `handle` must be 0 or a pointer returned by `isurus_rt_str_*`.
#[inline]
unsafe fn read_str_handle<'a>(handle: i64) -> &'a str {
    if handle == 0 {
        return "";
    }
    let ptr = handle as *const String;
    (*ptr).as_str()
}

/// Concatenate two string handles, returning a new string handle.
#[no_mangle]
pub extern "C" fn isurus_rt_str_concat(a: i64, b: i64) -> i64 {
    let out = unsafe {
        let mut s = String::from(read_str_handle(a));
        s.push_str(read_str_handle(b));
        s
    };
    Box::into_raw(Box::new(out)) as i64
}

/// Return byte length of a string handle.
#[no_mangle]
pub extern "C" fn isurus_rt_str_len(s: i64) -> i64 {
    unsafe { read_str_handle(s).len() as i64 }
}

/// Return `1` if two string handles have equal contents, else `0`.
#[no_mangle]
pub extern "C" fn isurus_rt_str_eq(a: i64, b: i64) -> i64 {
    unsafe { (read_str_handle(a) == read_str_handle(b)) as i64 }
}

/// Return `1` if `hay` contains `needle`, else `0`.
#[no_mangle]
pub extern "C" fn isurus_rt_str_contains(hay: i64, needle: i64) -> i64 {
    unsafe { read_str_handle(hay).contains(read_str_handle(needle)) as i64 }
}

#[no_mangle]
pub extern "C" fn isurus_rt_i64_to_str(val: i64) -> i64 {
    Box::into_raw(Box::new(val.to_string())) as i64
}

#[no_mangle]
pub extern "C" fn isurus_rt_f64_to_str(val: f64) -> i64 {
    Box::into_raw(Box::new(val.to_string())) as i64
}

#[no_mangle]
pub extern "C" fn isurus_rt_bool_to_str(val: i64) -> i64 {
    let s = if val != 0 { "true" } else { "false" };
    Box::into_raw(Box::new(s.to_string())) as i64
}

// ---------- Vec runtime helpers ----------

#[no_mangle]
pub extern "C" fn isurus_rt_vec_new() -> i64 {
    let v: Vec<i64> = Vec::new();
    Box::into_raw(Box::new(v)) as i64
}

#[no_mangle]
pub extern "C" fn isurus_rt_vec_push(vec_handle: i64, val: i64) {
    if vec_handle == 0 {
        return;
    }
    unsafe {
        let v = &mut *(vec_handle as *mut Vec<i64>);
        v.push(val);
    }
}

/// Pop from a vec, returning an `opt` tagged union cell (`tag=1` Some, `tag=0` None).
#[no_mangle]
pub extern "C" fn isurus_rt_vec_pop(vec_handle: i64) -> i64 {
    if vec_handle == 0 {
        return isurus_rt_enum_alloc(0, 0);
    }
    unsafe {
        let v = &mut *(vec_handle as *mut Vec<i64>);
        match v.pop() {
            Some(x) => isurus_rt_enum_alloc(1, x),
            None => isurus_rt_enum_alloc(0, 0),
        }
    }
}

/// Bounds-checked element read; traps with exit code `102` if out of bounds.
#[no_mangle]
pub extern "C" fn isurus_rt_vec_get(vec_handle: i64, idx: i64) -> i64 {
    unsafe {
        let v = &*(vec_handle as *const Vec<i64>);
        if idx < 0 || (idx as usize) >= v.len() {
            isurus_rt_bounds_trap(idx, v.len() as i64);
        }
        v[idx as usize]
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_vec_get_unchecked(vec_handle: i64, idx: i64) -> i64 {
    unsafe {
        let v = &*(vec_handle as *const Vec<i64>);
        *v.get_unchecked(idx as usize)
    }
}

/// Bounds-checked element write; traps with exit code `102` if out of bounds.
#[no_mangle]
pub extern "C" fn isurus_rt_vec_set(vec_handle: i64, idx: i64, val: i64) {
    unsafe {
        let v = &mut *(vec_handle as *mut Vec<i64>);
        if idx < 0 || (idx as usize) >= v.len() {
            isurus_rt_bounds_trap(idx, v.len() as i64);
        }
        v[idx as usize] = val;
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_vec_len(vec_handle: i64) -> i64 {
    if vec_handle == 0 {
        return 0;
    }
    unsafe { (*(vec_handle as *const Vec<i64>)).len() as i64 }
}

#[no_mangle]
pub extern "C" fn isurus_rt_vec_clear(vec_handle: i64) {
    if vec_handle == 0 {
        return;
    }
    unsafe {
        (*(vec_handle as *mut Vec<i64>)).clear();
    }
}

// ---------- Map runtime helpers ----------

#[no_mangle]
pub extern "C" fn isurus_rt_map_new() -> i64 {
    let m: BTreeMap<String, i64> = BTreeMap::new();
    Box::into_raw(Box::new(m)) as i64
}

/// Value-semantics snapshot: Perceus RC copies a `map` handle by cloning the
/// underlying map so later `set()` on the original does not mutate the snapshot.
#[no_mangle]
pub extern "C" fn isurus_rt_map_clone(map_handle: i64) -> i64 {
    if map_handle == 0 {
        return isurus_rt_map_new();
    }
    let cloned = unsafe { (*(map_handle as *const BTreeMap<String, i64>)).clone() };
    Box::into_raw(Box::new(cloned)) as i64
}

#[no_mangle]
pub extern "C" fn isurus_rt_map_set_str(map_handle: i64, key_handle: i64, val: i64) {
    unsafe {
        let m = &mut *(map_handle as *mut BTreeMap<String, i64>);
        m.insert(read_str_handle(key_handle).to_string(), val);
    }
}

/// Lookup string key in map, returning an `opt` cell (`tag=1` Some, `tag=0` None).
#[no_mangle]
pub extern "C" fn isurus_rt_map_get_str(map_handle: i64, key_handle: i64) -> i64 {
    unsafe {
        let m = &*(map_handle as *const BTreeMap<String, i64>);
        match m.get(read_str_handle(key_handle)) {
            Some(&v) => isurus_rt_enum_alloc(1, v),
            None => isurus_rt_enum_alloc(0, 0),
        }
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_map_has_str(map_handle: i64, key_handle: i64) -> i64 {
    unsafe {
        let m = &*(map_handle as *const BTreeMap<String, i64>);
        m.contains_key(read_str_handle(key_handle)) as i64
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_map_remove_str(map_handle: i64, key_handle: i64) -> i64 {
    unsafe {
        let m = &mut *(map_handle as *mut BTreeMap<String, i64>);
        match m.remove(read_str_handle(key_handle)) {
            Some(v) => isurus_rt_enum_alloc(1, v),
            None => isurus_rt_enum_alloc(0, 0),
        }
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_map_set_i64(map_handle: i64, key: i64, val: i64) {
    unsafe {
        let m = &mut *(map_handle as *mut BTreeMap<String, i64>);
        m.insert(key.to_string(), val);
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_map_get_i64(map_handle: i64, key: i64) -> i64 {
    unsafe {
        let m = &*(map_handle as *const BTreeMap<String, i64>);
        match m.get(&key.to_string()) {
            Some(&v) => isurus_rt_enum_alloc(1, v),
            None => isurus_rt_enum_alloc(0, 0),
        }
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_map_has_i64(map_handle: i64, key: i64) -> i64 {
    unsafe {
        let m = &*(map_handle as *const BTreeMap<String, i64>);
        m.contains_key(&key.to_string()) as i64
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_map_len(map_handle: i64) -> i64 {
    if map_handle == 0 {
        return 0;
    }
    unsafe { (*(map_handle as *const BTreeMap<String, i64>)).len() as i64 }
}

// ---------- I/O & assertion helpers ----------

/// Print a NUL-terminated UTF-8 string followed by a newline.
///
/// # Safety
/// `s` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn isurus_rt_println(s: *const c_char) {
    if s.is_null() {
        emit_line("");
        return;
    }
    if let Ok(text) = CStr::from_ptr(s).to_str() {
        emit_line(text);
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_println_str(handle: i64) {
    let text = unsafe { read_str_handle(handle) };
    emit_line(text);
}

#[no_mangle]
pub extern "C" fn isurus_rt_print_str(handle: i64) {
    let text = unsafe { read_str_handle(handle) };
    emit_str(text);
}

/// Print a signed 64-bit integer followed by a newline.
#[no_mangle]
pub extern "C" fn isurus_rt_print_i64(val: i64) {
    emit_line(&val.to_string());
}

#[no_mangle]
pub extern "C" fn isurus_rt_print_u64(val: u64) {
    emit_line(&val.to_string());
}

#[no_mangle]
pub extern "C" fn isurus_rt_print_f64(val: f64) {
    emit_line(&format!("{val}"));
}

#[no_mangle]
pub extern "C" fn isurus_rt_print_bool(val: i64) {
    emit_line(if val != 0 { "true" } else { "false" });
}

#[no_mangle]
pub extern "C" fn isurus_rt_assert(cond: i64) {
    if cond == 0 {
        eprintln!("assertion failed");
        std::process::exit(CONTRACT_TRAP_EXIT_CODE);
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_assert_eq_i64(a: i64, b: i64) {
    if a != b {
        eprintln!("assertion failed: {a} != {b}");
        std::process::exit(CONTRACT_TRAP_EXIT_CODE);
    }
}

#[no_mangle]
pub extern "C" fn isurus_rt_assert_eq_str(a: i64, b: i64) {
    unsafe {
        let sa = read_str_handle(a);
        let sb = read_str_handle(b);
        if sa != sb {
            eprintln!("assertion failed: \"{sa}\" != \"{sb}\"");
            std::process::exit(CONTRACT_TRAP_EXIT_CODE);
        }
    }
}

// ---------- Trap helpers ----------

/// Abort execution on a failed `pre`/`post` contract with exit status `101`.
#[no_mangle]
pub extern "C" fn isurus_rt_contract_trap(msg: *const c_char) -> ! {
    if !msg.is_null() {
        if let Ok(text) = unsafe { CStr::from_ptr(msg).to_str() } {
            eprintln!("contract violation: {text}");
        }
    } else {
        eprintln!("contract violation");
    }
    std::process::exit(CONTRACT_TRAP_EXIT_CODE);
}

/// Abort execution on a checked arithmetic overflow or division/modulo by zero with exit status `106`.
#[no_mangle]
pub extern "C" fn isurus_rt_arith_fail(op: *const c_char) -> ! {
    if !op.is_null() {
        if let Ok(text) = unsafe { CStr::from_ptr(op).to_str() } {
            eprintln!("arithmetic trap: {text}");
        }
    } else {
        eprintln!("arithmetic trap");
    }
    std::process::exit(ARITH_TRAP_EXIT_CODE);
}

/// Compact arithmetic trap helper invoked by Cranelift JIT machine code.
#[no_mangle]
pub extern "C" fn isurus_rt_arith_trap(code: i64) -> ! {
    let msg = match code {
        0 => "i64 addition overflow",
        1 => "i64 subtraction overflow",
        2 => "i64 multiplication overflow",
        3 => "division by zero",
        4 => "modulo by zero",
        5 => "i64 division overflow",
        6 => "i64 negation overflow",
        _ => "arithmetic overflow",
    };
    eprintln!("arithmetic trap: {msg}");
    std::process::exit(ARITH_TRAP_EXIT_CODE);
}

/// Bounds check trap helper invoked by vec get/set helpers.
#[no_mangle]
pub extern "C" fn isurus_rt_bounds_trap(idx: i64, len: i64) -> ! {
    eprintln!("index out of bounds: index {idx} >= length {len}");
    std::process::exit(BOUNDS_TRAP_EXIT_CODE);
}
