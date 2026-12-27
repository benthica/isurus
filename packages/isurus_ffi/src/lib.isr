mod isurus_ffi

// Pure-Isurus C FFI utility helpers using first-class extern "C".

extern "C" {
    pub fn strlen(s: c_str) -> c_size uses [FFI("c")]
    pub fn strcmp(a: c_str, b: c_str) -> c_int uses [FFI("c")]
    pub fn malloc(size: c_size) -> MutPtr[c_void] uses [FFI("c")]
    pub fn calloc(nmemb: c_size, size: c_size) -> MutPtr[c_void] uses [FFI("c")]
    pub fn free(p: MutPtr[c_void]) uses [FFI("c")]
    pub fn memcpy(dst: MutPtr[c_void], src: Ptr[c_void], n: c_size) -> MutPtr[c_void] uses [FFI("c")]
    pub fn memset(dst: MutPtr[c_void], val: c_int, n: c_size) -> MutPtr[c_void] uses [FFI("c")]
}

pub fn c_strlen(s: str) -> i64 uses [FFI("c")] {
    return strlen(cstr_from_str(s)) as i64
}

pub fn c_streq(a: str, b: str) -> bool uses [FFI("c")] {
    return (strcmp(cstr_from_str(a), cstr_from_str(b)) as i64) == 0
}
