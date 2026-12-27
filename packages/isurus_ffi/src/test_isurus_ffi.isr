mod test_isurus_ffi
import lib

pub fn test_c_strlen() -> bool uses [FFI("c")] {
    if c_strlen("") != 0 {
        return false
    }
    if c_strlen("isurus") != 6 {
        return false
    }
    return true
}

pub fn test_c_streq() -> bool uses [FFI("c")] {
    if !c_streq("hello", "hello") {
        return false
    }
    if c_streq("hello", "world") {
        return false
    }
    return true
}
