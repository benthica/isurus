//! Minimal `extern "C"` runtime shim signatures for `cranelift-jit`.
//!
//! Per `docs/superpowers/specs/2026-12-23-cranelift-backend-design.md`, these
//! symbols cover RC allocation/decrement, basic I/O, strings, math, and the
//! contract-trap exit path (`exit(101)`).

#![allow(dead_code)]

use std::ffi::CStr;
use std::os::raw::{c_char, c_void};

/// Contract failure exit code defined by Yant runtime semantics.
pub const CONTRACT_TRAP_EXIT_CODE: i32 = 101;

/// Out-of-bounds index trap exit code matching C99 runtime semantics.
pub const BOUNDS_TRAP_EXIT_CODE: i32 = 102;

/// Checked arithmetic / division-by-zero trap exit code matching C99 runtime semantics.
pub const ARITH_TRAP_EXIT_CODE: i32 = 106;

/// Allocate a reference-counted buffer of `size` bytes (stub layout for dev shim).
#[no_mangle]
pub extern "C" fn yant_rt_rc_alloc(size: usize) -> *mut c_void {
    if size == 0 {
        return std::ptr::null_mut();
    }
    let mut buf = vec![0u8; size].into_boxed_slice();
    let ptr = buf.as_mut_ptr() as *mut c_void;
    std::mem::forget(buf);
    ptr
}

/// Decrement reference count and free if zero (stub no-op until full RC header lands).
#[no_mangle]
pub extern "C" fn yant_rt_rc_dec(_ptr: *mut c_void) {
    // Full RC header management will mirror runtime/yant_rt.h when JIT lowering is wired.
}

/// Print a NUL-terminated UTF-8 string followed by a newline.
///
/// # Safety
/// `s` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn yant_rt_println(s: *const c_char) {
    if s.is_null() {
        println!();
        return;
    }
    if let Ok(text) = CStr::from_ptr(s).to_str() {
        println!("{text}");
    }
}

/// Print a signed 64-bit integer followed by a newline.
#[no_mangle]
pub extern "C" fn yant_rt_print_i64(val: i64) {
    println!("{val}");
}

/// Abort execution on a failed `pre`/`post` contract with exit status `101`.
#[no_mangle]
pub extern "C" fn yant_rt_contract_trap(msg: *const c_char) -> ! {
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
pub extern "C" fn yant_rt_arith_fail(op: *const c_char) -> ! {
    if !op.is_null() {
        if let Ok(text) = unsafe { CStr::from_ptr(op).to_str() } {
            eprintln!("arithmetic trap: {text}");
        }
    } else {
        eprintln!("arithmetic trap");
    }
    std::process::exit(ARITH_TRAP_EXIT_CODE);
}
