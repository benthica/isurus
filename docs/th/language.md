---
title: ภาษาและไลบรารีมาตรฐาน
lang: th
alt_url: /language
description: คู่มือไวยากรณ์ ชนิดข้อมูล Generics Perceus RC Concurrency Stdlib และรหัส Diagnostic ของภาษา Ur
---

# ภาษาและไลบรารีมาตรฐาน (Stdlib)

## ชนิดข้อมูลและการควบคุมการทำงาน

- ชนิดข้อมูลพื้นฐาน (Primitives): `i64`, `f64`, `bool`, `str`, `()`
- ฟังก์ชัน Generic: `fn id[T](x: T) -> T` แปลงเป็นโค้ดเฉพาะชนิดตั้งแต่ตอนคอมไพล์แบบ zero-cost (monomorphization)
- ข้อมูลเชิงประกอบ: `struct` พร้อมการเข้าถึงฟิลด์ และ tagged `enum` ที่แปลงเป็น C99 tagged union
- `match` แบบครบทุกกรณี (Exhaustive): รองรับทั้งแบบ statement และ expression (`E207_NON_EXHAUSTIVE_MATCH`)
- การจัดการ Error: `opt[T]` (`Some`/`None`), `res[T, E]` (`Ok`/`Err`) และตัวดำเนินการ `?` (`E208_INVALID_TRY_OP`)
- สัญญาเงื่อนไข (Contracts): `pre <cond>` และ `post (r) => <cond>` ตรวจสอบทั้งตอนรันและผ่าน `ur fuzz`

## ระบบโมดูลหลายไฟล์แบบ DAG

```ur
mod app
import v06_math
```

ตัวโหลดโมดูลจะจัดเรียง `<mod>.ur` ตามลำดับ topological order เปิดให้เข้าถึงเฉพาะรายการที่ประกาศ `pub` และปฏิเสธการ import วนซ้ำตั้งแต่ตอนคอมไพล์ (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`)

## คอลเลกชันแบบ Perceus RC

- `vec[T]`: `vec[T]()`, `[1, 2, 3]`, `push`, `pop`, `get`, `len`, การเข้าถึงแบบตรวจขอบเขต `v[i]`, `for x in v`
- `map[K, V]`: `map[K, V]()` รองรับคีย์ `i64`, `bool` หรือ `str` พร้อม `set`, `get`, `has`, `remove`, `len`
- พฤติกรรมหน่วยความจำใน `runtime/ur_rt.h`: แก้ไขแบบ in-place เมื่อ `rc == 1`, ทำ copy-on-write เมื่อ `rc > 1` และตรวจสอบสถิติได้ผ่าน `rc_live()` และ `rc_reuses()`

## Structured Concurrency และความปลอดภัยจาก Data Race

```ur
scope {
  spawn worker("a")
  spawn worker("b")
}
```

คำสั่ง `spawn` ใช้ได้เฉพาะภายในบล็อก `scope { ... }` (`E209_SPAWN_OUTSIDE_SCOPE`) และปฏิเสธการส่ง Perceus RC handle ที่ไม่ `Send` (`vec[T]`, `map[K, V]`) ข้ามเธรดตั้งแต่ตอนคอมไพล์ (`E215_NON_SEND_SPAWN_ARG`) โดยเธรดทั้งหมด (POSIX pthreads / Win32 threads) จะถูก join อัตโนมัติก่อนออกจากบล็อก

## ไลบรารีมาตรฐานที่ควบคุมด้วย Capability

| ฟังก์ชัน | ซิกเนเจอร์ | Capability |
| --- | --- | --- |
| `print`, `print_i64`, `print_f64`, `print_bool` | `(str \| i64 \| f64 \| bool) -> ()` | `IO` |
| `fs_read`, `fs_exists` | `(str) -> res[str, str]` / `(str) -> bool` | `FS.Read` |
| `fs_write`, `fs_remove` | `(str, str) -> res[i64, str]` / `(str) -> res[i64, str]` | `FS.Write` |
| `env_get`, `args_len`, `args_get` | `(str) -> opt[str]` / `() -> i64` / `(i64) -> opt[str]` | `Env` |
| `clock_now_ms` | `() -> i64` | `Clock` |
| `http_get`, `http_post` (รองรับ HTTP และ HTTPS/TLS) | `(str) -> res[str, str]` / `(str, str) -> res[str, str]` | `Net.Http` |
| `http_serve_once`, `http_serve_n` | `(i64, str) -> res[str, str]` / `(i64, i64, str) -> res[i64, str]` | `Net.Listen` |
| `proc_run`, `proc_status` | `(str) -> res[str, str]` / `(str) -> res[i64, str]` | `Proc` |
| `str_len`, `str_concat`, `str_contains`, `str_trim`, `str_eq`, `str_starts_with`, `str_slice` | ฟังก์ชันจัดการสตริงแบบบริสุทธิ์ | pure |
| `i64_to_str`, `i64_to_f64`, `f64_to_i64`, `f64_to_str`, `f64_abs` | การแปลงชนิดตัวเลขและคณิตศาสตร์ | pure |
| `json_get` | `(str, str) -> opt[str]` | pure |
| `assert`, `assert_eq`, `assert_str_eq` | ฟังก์ชันยืนยันผลสำหรับยูนิตเทสต์ | pure |

## รหัส Diagnostic

| รหัส | เงื่อนไขที่ตรวจพบ |
| --- | --- |
| `E204_MISSING_CAPABILITY` | เรียกฟังก์ชันที่มีผลข้างเคียงโดยไม่ได้ประกาศใน `uses [...]` |
| `E206_UNKNOWN_CAPABILITY` | ชื่อ Capability ใน `uses [...]` ไม่ถูกต้อง |
| `E207_NON_EXHAUSTIVE_MATCH` | `match` ไม่ครอบคลุมทุก variant ของ `enum` |
| `E208_INVALID_TRY_OP` | ใช้ `?` ในฟังก์ชันที่ return type ไม่รองรับ |
| `E209_SPAWN_OUTSIDE_SCOPE` | ใช้ `spawn` นอกบล็อก `scope { ... }` |
| `E210_POLICY_DENIED_CAPABILITY` | Capability ถูกปฏิเสธโดย `--allow`, `--deny` หรือ `ur.toml` |
| `E211_CIRCULAR_IMPORT` | พบการ import วนลูปในกราฟโมดูล |
| `E212_IMPORT_NOT_FOUND` | ไม่พบไฟล์โมดูลที่อ้างถึง |
| `E213_INVALID_MANIFEST` | ไม่พบหรือรูปแบบไฟล์ `ur.toml` ไม่ถูกต้อง |
| `E214_DEPENDENCY_CAP_EXCEEDED` | Dependency ใช้ Capability เกินโควต้าที่กำหนดใน `[dep_caps]` |
| `E215_NON_SEND_SPAWN_ARG` | ส่ง Perceus RC handle ที่ไม่ `Send` (`vec`/`map`) เข้า `spawn` |
