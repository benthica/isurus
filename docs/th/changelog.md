---
title: บันทึกการเปลี่ยนแปลง
lang: th
alt_url: /changelog
description: ประวัติการพัฒนาและเวอร์ชันทั้งหมดของภาษา Isurus ตั้งแต่ v0.1.0 จนถึง v2.7.0
---

# บันทึกการเปลี่ยนแปลง (Changelog)

สามารถดูแท็กและไฟล์ดาวน์โหลดของทุกเวอร์ชันได้ที่ [GitHub Releases](https://github.com/__ORG_ISURUSNA__/isurus/releases)

## ยังไม่ปล่อย (หลัง v2.7.0)

### `02f0ad3` (`feat/mega-swarm-all`) — Hardening, ลายเซ็น PQC ลูกผสม, PoW/tarpit, RC elision และ YDIR validator
- Compiler hardening (`1916daa`, `#15` `[~]`): flag `--hardened` แบบเลือกตาม target และ compiler ใน `src/cc.rs` — PIE (`-fPIE`/`-pie`), Full RELRO (`-Wl,-z,relro,-z,now`), NX stack (`-Wl,-z,noexecstack`), stack canary, `-U_FORTIFY_SOURCE` + `-D_FORTIFY_SOURCE=3` (fallback `=2`), CET `endbr64` (`-fcf-protection=full` บน x86_64; `-mbranch-protection=standard` บน aarch64 Linux), `-fzero-call-used-regs=used-gpr` และ Clang CFI แบบ opt-in (`ISURUS_ENABLE_CFI=1`) พร้อมคง `check_native_min_cc` (`E255`)
- ลายเซ็น PQC ลูกผสม (`5ae6393`, `#12` `[~]`): `Ed25519 + ML-DSA-65` (`runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`, `tests/hybrid_sig.rs`) ยืนยันตาม RFC 8032 — 5,619 keygen/s, 2,033 sign/s, 3,837 verify/s และ false accepts 0/1,000
- Hardware keys (`5ae6393`, `#13` `[~]`): probe ผู้ให้บริการ `hwkey` บน Unix (`macos_keychain`, `tpm2_tss2`, `secret_tool`) พร้อมข้อความวินิจฉัยแบบ fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE` เมื่อยังไม่ได้เปิดใช้ native backend binding
- Deception runtime (`d698a47`, `#18` `[~]`): adaptive FIPS 180-4 SHA-256 PoW (`isurus_deception_pow_difficulty`, `isurus_deception_pow_issue`, `isurus_deception_pow_verify_sha256`, 1.16M H/s) และตัวช่วย tarpit แบบมีขอบเขตและไม่บล็อก (non-blocking)
- Perceus RC (`02f0ad3`, `#20` `[~]`): immortal static string RC elision (803M ops/s) และ empty-table atomic fast path (`isurus_str_rc_live_fast` ใน `runtime/isurus_rt.h`)
- Cranelift companion (`77aad63` `[~]`): ตัวตรวจสอบ YDIR v1 แบบ standalone ที่ `tools/isurus-cranelift/` (ไม่มี dependency เพิ่มใน root crate, ผ่าน 15/15 CLI cases, exit `75` เพื่อ fallback ไปยัง C99; ส่วน live JIT lowering ยังเป็นงานถัดไป)
- Benchmark ของเครื่องมือ (debug): `isurus check` — `1.54 ms` เล็ก / `2.63 ms` กลาง / `23.55 ms` ใหญ่; `isurus mcp` `isurus_check` (p50) — `0.35 ms` เล็ก / `1.52 ms` กลาง / `7.99 ms` ใหญ่

### `75e094b` — แพตช์เอนจินและเอกสารออกแบบ
- Lexer: รองรับ hex escape แบบ ASCII `\xNN` (`0x01`..=`0x7f`) พร้อมปฏิเสธ NUL, non-ASCII, รูปแบบไม่ครบ และอักขระที่ไม่ใช่เลขฐานสิบหกด้วย `E101_LEX_ERROR`
- Control flow: เพิ่ม `continue` และ `break` ในลูป `while`/`for` (`E252_CONTINUE_OUTSIDE_LOOP`, `E253_BREAK_OUTSIDE_LOOP`) พร้อมคืนทรัพยากร Perceus RC และ `zeroize` ข้ามสโคปที่ซ้อนกัน
- Structs: เพิ่ม `Stmt::FieldAssign` (`x.f = expr`) ครบทั้ง parser, checker, formatter, loader, monomorphizer, audit, prover (แจ้งข้อผิดพลาดว่ายังไม่รองรับอย่างชัดเจน) และ C99 codegen (ปลอดภัยต่อ Perceus RC สำหรับฟิลด์ `str`)
- Runtime และ Perceus RC: แก้บั๊ก UAF ใน `ISURUS_DEFINE_MAP_set` (ลด RC ค่าเดิมหลัง retain ค่าใหม่), ห่อค่าคืนใน runtime helper C99 จำนวน 15 ฟังก์ชัน (24 จุด) ด้วย `isurus_str_own`, ขยาย `is_borrowed_alias` ให้ครอบคลุม `.get`/`.at` และ `?` และเพิ่ม `_dec` สำหรับตัวแปรชั่วคราวใน `map.set`/`vec.push`
- Debugging: เพิ่มคำสั่ง `#line` ระดับ statement เมื่อเปิด `--debug` (`emit_c_with_options`, escape ชื่อโมดูลด้วย `c_escape`)
- ประสิทธิภาพ: ปรับ `ml_cosine_sim` เป็น single-pass, แคชพอยน์เตอร์ใน `ml_dot`, hoist พอยน์เตอร์แถวใน tensor `matmul` และปรับ `isurus_str_replace` ให้ออกเร็วเมื่อไม่พบคำค้นพร้อมคำนวณความยาวท้ายครั้งเดียว
- เอกสารออกแบบ (Proposed): เพิ่ม [`2026-12-23-cranelift-backend-design.md`](../docs/superpowers/specs/2026-12-23-cranelift-backend-design.md) และ [`2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md`](../docs/superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md)

### `5069abb` — ปรับปรุง UX ของ CLI และข้อความวินิจฉัย
- CLI: ปฏิเสธ flag `-`/`--` ที่ไม่รู้จักใน `parse_common_args` ด้วย `E001_IO_ERROR` (แนะนำให้ใช้ `--` ก่อนส่ง flag ให้โปรแกรม)
- Parser: ปรับข้อความเมื่อขาดจุลภาคใน struct declaration/literal เป็น `"expected ',' after struct field (or '}' to close struct)"`
- Checker: เพิ่มคำแนะนำสำหรับ `vec.at` ให้ใช้ `v[i]` หรือ `v.get(i)` (`E201_UNKNOWN_SYMBOL`) โดยคืนชนิดของ element เพื่อป้องกัน error ลุกลามเป็น `i64`
- Codegen: escape ไบต์ควบคุม ASCII (`0x00`..=`0x1f`, `0x7f`) เป็นเลขฐานแปด 3 หลักใน `c_escape`

## v2.7.0
- เพิ่มชนิดข้อมูล `f32` และ `tensor[T, ...]` แบบ static shape
- เพิ่มรองรับ WebSocket frames, streaming stdout และ `Crypto.HardwareKey` แบบ native
- เสริมความปลอดภัยด้วย `isurus_secret_barrier` และ `--hardened` MTD layout randomization
- เพิ่ม Perceus RC สำหรับคืนหน่วยความจำอัตโนมัติของ `str` แบบ dynamic
- เพิ่ม stdlib: `fs_list_dir`, ตัวเข้ารหัส CSV/TOML, `time_format_tz`, `http_route_match` และ `ws_accept_key`

## v2.6.0
- ฝัง NIST FIPS-203 ML-KEM-768 + X-Wing hybrid KEM แบบ vendored C99 ใน runtime
- ฝังลายเซ็นหลังยุคควอนตัม NIST FIPS-204 ML-DSA-65 (`mldsa-native v2.1.0`)
- เพิ่ม Hybrid PQC KEM/Sign envelopes, `sleep_ms` และ MCP 12 เครื่องมือ (`isurus_replay`, `isurus_trace_diff`)
- เพิ่มตัวช่วย JSON แบบเข้มงวด, การอ่าน CLI flags และฟังก์ชันเวลา UTC
- เพิ่มการตรวจ SHA-256 ของ dependencies, Git dependencies และ incremental build cache

## v2.5.0
ปิดครบทั้ง registry `E228`–`E246` (19/19 diagnostics) ภายใต้ `__ORG_ISURUSNA__/isurus`
- เพิ่ม First-class Closures (`fn(params...) -> Ret [uses [...]] { body }`) พร้อมการตรวจ static capture safety (`E237_CLOSURE_CAPTURE_MOVE`, `E238_CLOSURE_NON_SEND_CAPTURE`, `E239_CLOSURE_CAP_ESCAPE`) และ hoist เป็น `static` C99 function สำหรับ non-capturing closures
- เพิ่ม Static Contract Prover บนฐาน `Interval` analysis (`E234_PRECONDITION_VIOLATED`, `E235_POSTCONDITION_VIOLATED`, `E236_CONTRADICTORY_PRE`)
- เพิ่ม Cross-Compile `--target <triple>` ใน `isurus build` พร้อมเลือก linker flags และ cache key ตาม target OS
- เพิ่ม `isurus lock --check` / `--verify` พร้อมตรวจ `E240_PKG_FETCH_FAILED`, `E241_PKG_CHECKSUM_MISMATCH`, `E242_PKG_VERSION_CONFLICT` และ `E243_PKG_INVALID_LOCKFILE`
- เพิ่ม `Crypto.HardwareKey` builtins และ fail-closed guards (`E244_HWKEY_EXPORT_FORBIDDEN`, `E245_HWKEY_BACKEND_UNAVAILABLE`, `E246_HWKEY_RAW_ENV_ORIGIN`)

## v2.4.0
release แรกอย่างเป็นทางการภายใต้ชื่อ **Isurus** (เปลี่ยนชื่อจาก Ur แบบเต็มรูปแบบไม่มี fallback alias: `isurus`, CLI `isurus`, นามสกุล `.isr`, `isurus.toml`, `isurus.lock`, `runtime/isurus_rt.h`, repo `dek1billiontoken/isurus`)
- เพิ่ม Static Traits & Interfaces แบบ zero-cost static dispatch (`E229_MISSING_TRAIT_IMPL`, `E230_TRAIT_SIG_MISMATCH`, `E231_DUPLICATE_TRAIT_IMPL`)
- เพิ่ม Static Interval Analysis ตรวจหารด้วยศูนย์และ shift เกินช่วงตอนคอมไพล์ (`E232_DIV_BY_ZERO`, `E233_SHIFT_OUT_OF_RANGE`)
- เพิ่ม Cross-OS Async I/O Reactor (`epoll` บน Linux, `kqueue` บน macOS/FreeBSD, `WSAPoll` บน Windows)
- เพิ่ม Deep Container RC hooks (retain-on-insert สำหรับ `vec`/`map`), `ISURUS_CC_FLAGS` และ job CI `asan-lsan`
- รองรับ capability ใน `Type::Fn` และ `is_send_type` แบบ fail-closed
- เพิ่ม stdlib parsers แบบเข้มงวด (`json_parse_i64`, `json_obj_get`, `csv_parse_field`, `toml_get`)
- เพิ่ม `utf8_char_count`, Thompson NFA `regex_match` แบบ linear-time และตัวช่วยเวลา ISO-8601

## v1.3.1
- ฝัง C runtime (`isurus_rt.h`) ในตัวคอมไพเลอร์สำหรับการใช้งานแบบ standalone
- เพิ่ม `isurus --version` และรองรับ `zig cc`
- เพิ่ม [สนามทดลอง (Playground) บนเบราว์เซอร์ผ่าน WebAssembly](./playground) และรองรับเว็บไซต์ภาษาไทย

## [v1.3.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v1.3.0)
- รองรับทุกระบบปฏิบัติการอย่างสมบูรณ์: Linux (`x86_64`, `arm64`), macOS (`arm64`, `x86_64`) และ Windows (`x86_64`)
- ตัวขับเคลื่อน C99 ข้ามระบบปฏิบัติการ (`src/cc.rs`) รองรับ `cc`, `clang`, `gcc` และ MSVC `cl`
- อัปเกรด `runtime/isurus_rt.h` รองรับทั้ง POSIX และ Win32 (Winsock2, Win32 threads, `CreateProcessA` สำหรับ `curl.exe`)

## [v1.2.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v1.2.0)
- เพิ่มชนิดเลขทศนิยม `f64` และฟังก์ชันคณิตศาสตร์/การแปลงชนิด
- เพิ่มฟังก์ชัน Generic แบบ compile-time monomorphization (`src/mono.rs`)
- เพิ่มการตรวจความปลอดภัย data race ตอนคอมไพล์ (`E215_NON_SEND_SPAWN_ARG`)
- รองรับ `https://` TLS ใน `http_get`/`http_post` และเซิร์ฟเวอร์หลายรีเควสต์ `http_serve_n`

## [v1.1.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v1.1.0)
- เพิ่ม CLI args (`args_len`, `args_get`), ระบบไฟล์ (`fs_exists`, `fs_remove`) และสตริง (`str_starts_with`, `str_slice`)
- เพิ่ม Sandbox 4 ด้าน (`allow_cmds`, `allow_env` ร่วมกับ `allow_hosts`, `allow_paths`)
- เพิ่ม `isurus audit --sarif` (SARIF 2.1.0), `isurus lsp` definition/formatting และ `isurus build --release`

## [v1.0.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v1.0.0)
- ล็อกสเปก `SPEC.md` 1.0 พร้อมรับประกันความเข้ากันได้ตลอดสาย `1.x`
- เพิ่มตัวอย่าง CLI self-hosted (`examples/isurus_healthcheck.isr`) และชุดทดสอบ AI self-repair 10 โจทย์

## [v0.9.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.9.0)
- เพิ่ม scoped policy (`allow_hosts`, `allow_paths`), `isurus lock` (`isurus.lock` + `[dep_caps]`) และ `isurus lsp`

## [v0.8.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.8.0)
- เพิ่ม stdlib สตริงและ JSON, ยูนิตเทสต์ `isurus test` + MCP tool ที่ 8 (`isurus_test`) และ `Net.Listen` (`http_serve_once`)

## [v0.7.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.7.0)
- เพิ่ม `Net.Http` (`http_get`, `http_post`), `Proc` (`proc_run`, `proc_status`), `isurus.toml` และ `isurus init`

## [v0.6.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.6.0)
- เพิ่มระบบโมดูลหลายไฟล์แบบ DAG (`import`) และ `map[K, V]` แบบ Perceus RC

## [v0.5.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.5.0)
- เพิ่มนโยบาย Capability (`--allow`/`--deny`), `isurus audit --diff` และ `isurus fuzz`

## [v0.4.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.4.0)
- เพิ่ม MCP server (`isurus mcp`), stdlib พื้นฐาน (`fs_read`, `fs_write`, `env_get`, `clock_now_ms`) และ `scope { spawn ... }`

## [v0.3.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.3.0)
- เพิ่ม `opt[T]`, `res[T, E]`, `?`, Perceus RC `vec[T]` และตัวจัดรูปแบบ `isurus fmt`

## [v0.2.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.2.0)
- เพิ่ม `struct`, tagged `enum` และ exhaustive `match`

## [v0.1.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/tag/v0.1.0)
- คอมไพเลอร์ Pure Rust รุ่นแรกพร้อมระบบตรวจสอบ Type/Capability, `pre`/`post` contracts, `isurus audit` และ backend ISO C99
