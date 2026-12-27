mod test_isurus_zlib

import lib

pub fn test_constants() -> bool uses [] {
    assert(Z_OK() == 0)
    assert(Z_STREAM_END() == 1)
    assert(Z_BEST_COMPRESSION() == 9)
    assert(Z_DEFAULT_COMPRESSION() == -1)
    return true
}

pub fn test_version_and_checksums() -> bool uses [FFI("z")] {
    let ver: str = version()
    assert(str_len(ver) > 0)
    assert(crc32_str("123456789") == 3421780262)
    assert(adler32_str("Wikipedia") == 300286872)
    assert(crc32_str("") == 0)
    assert(adler32_str("") == 1)
    assert(compressBound(1024 as c_ulong) as i64 > 1024)
    return true
}
