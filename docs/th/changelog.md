---
title: บันทึกการเปลี่ยนแปลง
lang: th
alt_url: /changelog
description: ประวัติการพัฒนาและเวอร์ชันทั้งหมดของภาษา Ur ตั้งแต่ v0.1.0 จนถึง v1.3.1
---

# บันทึกการเปลี่ยนแปลง (Changelog)

สามารถดูแท็กและไฟล์ดาวน์โหลดของทุกเวอร์ชันได้ที่ [GitHub Releases](https://github.com/dek1billiontoken/ur/releases)

## v1.3.1
- ฝัง C runtime (`ur_rt.h`) ในตัวคอมไพเลอร์สำหรับการใช้งานแบบ standalone
- เพิ่ม `ur --version` และรองรับ `zig cc`
- เพิ่ม [สนามทดลอง (Playground) บนเบราว์เซอร์ผ่าน WebAssembly](./playground) และรองรับเว็บไซต์ภาษาไทย

## [v1.3.0](https://github.com/dek1billiontoken/ur/releases/tag/v1.3.0)
- รองรับทุกระบบปฏิบัติการอย่างสมบูรณ์: Linux (`x86_64`, `arm64`), macOS (`arm64`, `x86_64`) และ Windows (`x86_64`)
- ตัวขับเคลื่อน C99 ข้ามระบบปฏิบัติการ (`src/cc.rs`) รองรับ `cc`, `clang`, `gcc` และ MSVC `cl`
- อัปเกรด `runtime/ur_rt.h` รองรับทั้ง POSIX และ Win32 (Winsock2, Win32 threads, `CreateProcessA` สำหรับ `curl.exe`)

## [v1.2.0](https://github.com/dek1billiontoken/ur/releases/tag/v1.2.0)
- เพิ่มชนิดเลขทศนิยม `f64` และฟังก์ชันคณิตศาสตร์/การแปลงชนิด
- เพิ่มฟังก์ชัน Generic แบบ compile-time monomorphization (`src/mono.rs`)
- เพิ่มการตรวจความปลอดภัย data race ตอนคอมไพล์ (`E215_NON_SEND_SPAWN_ARG`)
- รองรับ `https://` TLS ใน `http_get`/`http_post` และเซิร์ฟเวอร์หลายรีเควสต์ `http_serve_n`

## [v1.1.0](https://github.com/dek1billiontoken/ur/releases/tag/v1.1.0)
- เพิ่ม CLI args (`args_len`, `args_get`), ระบบไฟล์ (`fs_exists`, `fs_remove`) และสตริง (`str_starts_with`, `str_slice`)
- เพิ่ม Sandbox 4 ด้าน (`allow_cmds`, `allow_env` ร่วมกับ `allow_hosts`, `allow_paths`)
- เพิ่ม `ur audit --sarif` (SARIF 2.1.0), `ur lsp` definition/formatting และ `ur build --release`

## [v1.0.0](https://github.com/dek1billiontoken/ur/releases/tag/v1.0.0)
- ล็อกสเปก `SPEC.md` 1.0 พร้อมรับประกันความเข้ากันได้ตลอดสาย `1.x`
- เพิ่มตัวอย่าง CLI self-hosted (`examples/ur_healthcheck.ur`) และชุดทดสอบ AI self-repair 10 โจทย์

## [v0.9.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.9.0)
- เพิ่ม scoped policy (`allow_hosts`, `allow_paths`), `ur lock` (`ur.lock` + `[dep_caps]`) และ `ur lsp`

## [v0.8.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.8.0)
- เพิ่ม stdlib สตริงและ JSON, ยูนิตเทสต์ `ur test` + MCP tool ที่ 8 (`ur_test`) และ `Net.Listen` (`http_serve_once`)

## [v0.7.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.7.0)
- เพิ่ม `Net.Http` (`http_get`, `http_post`), `Proc` (`proc_run`, `proc_status`), `ur.toml` และ `ur init`

## [v0.6.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.6.0)
- เพิ่มระบบโมดูลหลายไฟล์แบบ DAG (`import`) และ `map[K, V]` แบบ Perceus RC

## [v0.5.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.5.0)
- เพิ่มนโยบาย Capability (`--allow`/`--deny`), `ur audit --diff` และ `ur fuzz`

## [v0.4.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.4.0)
- เพิ่ม MCP server (`ur mcp`), stdlib พื้นฐาน (`fs_read`, `fs_write`, `env_get`, `clock_now_ms`) และ `scope { spawn ... }`

## [v0.3.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.3.0)
- เพิ่ม `opt[T]`, `res[T, E]`, `?`, Perceus RC `vec[T]` และตัวจัดรูปแบบ `ur fmt`

## [v0.2.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.2.0)
- เพิ่ม `struct`, tagged `enum` และ exhaustive `match`

## [v0.1.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.1.0)
- คอมไพเลอร์ Pure Rust รุ่นแรกพร้อมระบบตรวจสอบ Type/Capability, `pre`/`post` contracts, `ur audit` และ backend ISO C99
