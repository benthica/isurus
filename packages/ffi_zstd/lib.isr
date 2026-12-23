mod ffi_zstd

// Curated Zstd FFI wrapper gated by FFI("zstd").
// Hardening:
//   - No secondary IO/FS/Net capabilities required.
//   - Compression/decompression contexts are linear structs.
//   - Decompression enforces a mandatory max_output_bytes cap (zip-bomb guard).

pub linear struct ZstdCCtx {
    handle: i64,
}

pub linear struct ZstdDCtx {
    handle: i64,
}

extern fn isurus_zstd_create_cctx() -> i64 uses [FFI("zstd")]
extern fn isurus_zstd_free_cctx(ctx: i64) -> i64 uses [FFI("zstd")]
extern fn isurus_zstd_create_dctx() -> i64 uses [FFI("zstd")]
extern fn isurus_zstd_free_dctx(ctx: i64) -> i64 uses [FFI("zstd")]
extern fn isurus_zstd_compress_bound(src_len: i64) -> i64 uses [FFI("zstd")]
extern fn isurus_zstd_compress(ctx: i64, src: str, level: i64) -> str uses [FFI("zstd")]
extern fn isurus_zstd_decompress_capped(ctx: i64, src: str, max_output_bytes: i64) -> str uses [FFI("zstd")]
extern fn isurus_zstd_version_number() -> i64 uses [FFI("zstd")]

pub fn zstd_cctx_new() -> ZstdCCtx
    uses [FFI("zstd")]
{
    return ZstdCCtx { handle: isurus_zstd_create_cctx() }
}

pub fn zstd_cctx_free(ctx: ZstdCCtx) -> i64
    uses [FFI("zstd")]
{
    return isurus_zstd_free_cctx(ctx.handle)
}

pub fn zstd_dctx_new() -> ZstdDCtx
    uses [FFI("zstd")]
{
    return ZstdDCtx { handle: isurus_zstd_create_dctx() }
}

pub fn zstd_dctx_free(ctx: ZstdDCtx) -> i64
    uses [FFI("zstd")]
{
    return isurus_zstd_free_dctx(ctx.handle)
}

pub fn zstd_compress_bound(src_len: i64) -> i64
    uses [FFI("zstd")]
    pre src_len >= 0
{
    return isurus_zstd_compress_bound(src_len)
}

pub fn zstd_compress(ctx: i64, src: str, level: i64) -> str
    uses [FFI("zstd")]
    pre ctx != 0
    pre level >= 1
    pre level <= 22
{
    return isurus_zstd_compress(ctx, src, level)
}

pub fn zstd_decompress_guarded(ctx: i64, src: str, max_output_bytes: i64) -> str
    uses [FFI("zstd")]
    pre ctx != 0
    pre max_output_bytes > 0
{
    return isurus_zstd_decompress_capped(ctx, src, max_output_bytes)
}

pub fn zstd_version_number() -> i64
    uses [FFI("zstd")]
{
    return isurus_zstd_version_number()
}
