---
lang: th
alt_url: /tutorial
title: บทเรียน (Tutorial)
description: บทเรียน Isurus v2.7.0 แบบลงมือทำจริง ครอบคลุมชนิดข้อมูล Contracts ระบบความปลอดภัย FFI และ Stdlib
---

# บทเรียนภาษา Isurus (`v2.7.0`)

ตัวอย่างโค้ดทุกชิ้นในหน้านี้ผ่านการคอมไพล์และรันจริงด้วย `isurus run` หากยังไม่ได้ติดตั้ง สามารถดูขั้นตอนได้ในหน้า [เริ่มต้นใช้งาน](./getting-started) หรือทดลองใน [สนามทดลอง (Playground)](./playground)

## 1. Hello, World และ Capabilities

ทุกไฟล์ `.isr` เริ่มต้นด้วย `mod <name>` และทุกฟังก์ชันที่ทำงานแบบมี side effect ต้องประกาศสิทธิ์ใน `uses [...]` เสมอ

```isurus
mod hello

fn greet(name: str) -> unit uses [IO] {
    print(name)
}

fn main() -> unit uses [IO] {
    greet("Hello from Isurus!")
}
```

รันด้วยคำสั่ง:

```bash
isurus run hello.isr
# Hello from Isurus!
```

หากลบ `uses [IO]` ออกจาก `greet` หรือ `main` คอมไพเลอร์จะหยุดทันทีตั้งแต่ขั้น type check ก่อนสร้างโค้ด C

## 2. ชนิดตัวเลข, Checked Arithmetic และ `bytes[N]`

การคำนวณ `i64` จะตรวจสอบ overflow และการหารด้วยศูนย์โดยค่าเริ่มต้น (exit code `106`) หากต้องการให้ wrap จริงให้เรียก `wrapping_*` ส่วนชนิด unsigned (`u8`, `u32`, `u64`) และ `bytes[N]` ที่ปลอดภัยกับ `\0` รองรับ bitwise และ `rotl`/`rotr`

```isurus
mod nums

fn main() -> unit uses [IO] {
    let a: i64 = 10
    let b: i64 = 20
    print_i64(a + b)

    let w: i64 = wrapping_add(9223372036854775807, 1)
    print_i64(w)

    let x: u32 = 1
    let mask: u32 = rotl(x, 4)
    print_u32(mask)

    let key: bytes[4] = bytes_zero()
    print_i64(key.len())
}
```

ผลลัพธ์:

```text
30
-9223372036854775808
16
4
```

## 3. การออกแบบข้อมูล: `struct`, `enum`, `match` และ `res[T, E]`

Isurus ใช้ tagged enum และบังคับ `match` ให้ครบทุกกรณี (`E207` หากขาด)

```isurus
mod modeling

struct Point { x: i64, y: i64 }

enum Status {
    Ok(i64),
    Failed(str),
}

fn safe_div(a: i64, b: i64) -> res[i64, str] {
    if b == 0 {
        return Err("division by zero")
    }
    return Ok(a / b)
}

fn main() -> unit uses [IO] {
    let p: Point = Point { x: 3, y: 4 }
    print_i64(p.x + p.y)

    let s: Status = Status.Ok(200)
    match s {
        Status.Ok(code) => { print_i64(code) },
        Status.Failed(msg) => { print(msg) },
    }

    match safe_div(10, 2) {
        Ok(v) => { print_i64(v) },
        Err(e) => { print(e) },
    }
}
```

ผลลัพธ์:

```text
7
200
5
```

## 4. Runtime Contracts (`pre` / `post`) และการดีบัก

ประกาศเงื่อนไขก่อนและหลังเรียกฟังก์ชันได้โดยตรง หากไม่ผ่านโปรแกรมจะหยุดด้วย exit code `101` พร้อม `.isr` stack trace (ในโหมดปกติ)

```isurus
mod contracts

fn clamp_positive(x: i64) -> i64
    pre x >= 0
    post(r) => r >= 1
{
    if x == 0 {
        return 1
    }
    return x
}

fn main() -> unit uses [IO] {
    print_i64(clamp_positive(5))
}
```

คอมไพล์พร้อม debug symbols และ `#line` source maps:

```bash
isurus build --debug contracts.isr -o contracts
```

## 5. ระบบความปลอดภัยระดับ Type: `secret[T]`, `untrusted[T]`, `canary[T]` และ `linear`

- `secret[T]` (`E216`/`E217`/`E220`): ห้ามพิมพ์หรือเอาไปใช้ในเงื่อนไข เปรียบเทียบแบบ constant-time (`==`/`!=`, `ct_eq`) และล้างหน่วยความจำอัตโนมัติเมื่อออกจาก scope (`isurus_zeroize`)
- `untrusted[T]` (`E223`): ห้ามส่งข้อมูลภายนอกเข้า `FS.*`, `Proc`, หรือ `Net.*` จนกว่าจะผ่านการตรวจสอบและเรียก `trust(...)`
- `linear struct` (`E219`): บังคับใช้ครั้งเดียว กันการใช้ nonce หรือ resource ซ้ำ
- `canary[T]` (`E224`/`E225`/`E226`): แยก honeytoken ออกจากความลับจริงและห้ามถือ capability สำคัญ

```isurus
mod security

fn validate_path(raw: untrusted[str]) -> str
    post(r) => str_len(r) > 0
{
    return trust(raw)
}

fn main() -> unit uses [IO, Crypto.Rng, Deception.Alert] {
    let k1: secret[str] = secret("my-key-123")
    let k2: secret[str] = secret("my-key-123")
    print_bool(k1 == k2)

    let user_in: untrusted[str] = untrusted("./data/config.txt")
    print(validate_path(user_in))

    let _nonce: u64 = csprng_u64()
    let _decoy: canary[str] = canary("honeytoken-value")
    deception_alert("tutorial-check")
}
```

Stdout:

```text
true
./data/config.txt
```

Stderr:

```text
ISURUS DECEPTION ALERT: tutorial-check
```

## 6. Safe C FFI (`extern fn`) และ Stdlib ใช้งานจริง

เรียกฟังก์ชันภาษา C ภายนอกได้อย่างปลอดภัยภายใต้ `uses [FFI]` (หากลืมจะได้ `E204_MISSING_CAPABILITY`) พร้อมฟังก์ชัน stdlib ที่ใช้บ่อยอย่าง `str_replace`, `path_join` และ `stdin_read_line`

```isurus
mod ffi_stdlib

extern fn fabs(x: f64) -> f64 uses [FFI]

fn main() -> unit uses [FFI, IO] {
    let s: str = str_replace("isurus-old-docs", "old", "v1.9")
    print(s)
    print(path_join("docs/th", "tutorial.md"))
    print_f64(fabs(-3.5))
}
```

ผลลัพธ์:

```text
isurus-v1.9-docs
docs/th/tutorial.md
3.5
```

สำหรับงานโปรดักชัน สามารถ build ด้วย `--hardened` เพื่อตัดรายละเอียด contract และ stack trace ออกจากข้อความ error (zero-oracle) และเปิด stack protector:

```bash
isurus build --hardened ffi_stdlib.isr -o ffi_stdlib
```

## ขั้นตอนถัดไป

- ดูรายการอ้างอิงฉบับเต็มที่ [ภาษาและ Stdlib](./language)
- ตรวจสอบ capability diff และขอบเขตความลับด้วย `isurus audit` และ `isurus audit --sarif`
- เชื่อมต่อ AI Agent ผ่าน `isurus mcp` (ดูรายละเอียดใน `AGENTS.md`)
