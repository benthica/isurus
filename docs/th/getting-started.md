---
title: เริ่มต้นใช้งาน
lang: th
alt_url: /getting-started
description: คู่มือติดตั้ง สร้างโปรเจกต์ คำสั่ง CLI และเชื่อมต่อ AI Agent ผ่าน MCP
---

# เริ่มต้นใช้งาน

[ดาวน์โหลด Ur](./download) แล้วเพิ่มไฟล์ปฏิบัติการลงใน `PATH` หรือหากต้องการคอมไพล์จากซอร์สโค้ด ให้ติดตั้ง Rust และ C compiler แล้วรันคำสั่งต่อไปนี้:

```bash
git clone https://github.com/dek1billiontoken/ur.git
cd ur
cargo test --locked --release
cargo install --locked --path .
```

## สร้างโปรเจกต์ใหม่

สร้างโฟลเดอร์โปรเจกต์พร้อมไฟล์ `ur.toml` และ `src/main.ur`:

```bash
ur init my_app
cd my_app
```

ตัวอย่าง `ur.toml` เริ่มต้น:

```toml
[package]
name = "my_app"
version = "0.1.0"
entry = "src/main.ur"

[policy]
allow = ["IO"]
deny = ["Proc", "Net.Http", "FFI"]

[fuzz]
iters = 500
```

เมื่อไม่ได้ระบุชื่อไฟล์ `.ur` ตัว `ur` จะโหลด `./ur.toml` อัตโนมัติ (หรือระบุผ่าน `--manifest <path>`):

```bash
ur check
ur run
ur build --release
ur audit --sarif
ur fuzz --ai
```

## สรุปคำสั่ง CLI

| คำสั่ง | การทำงาน |
| --- | --- |
| `ur init [dir]` | สร้างโครงสร้างโปรเจกต์ `ur.toml` และ `src/main.ur` |
| `ur check [--ai] [--manifest <ur.toml>] [--allow <caps>] [--deny <caps>] [<file.ur>]` | ตรวจสอบ Type, Capability และ Policy |
| `ur run [--release] [--manifest <ur.toml>] [<file.ur>] [-- <args...>]` | คอมไพล์เป็น ISO C99 native binary แล้วรันทันที |
| `ur build [--release] [--manifest <ur.toml>] [<file.ur>] [-o <out>]` | สร้างไฟล์ native binary (`--release` เปิด `-O3 -DNDEBUG`) |
| `ur audit [--sarif] [--manifest <ur.toml>] [<file.ur>]` | แสดงสรุปส่วนที่มนุษย์ต้องตรวจสอบ 10% (หรือส่งออก SARIF 2.1.0 JSON) |
| `ur audit --diff [--ai] <old.ur> <new.ur>` | เปรียบเทียบการเปลี่ยนแปลงของ Capability และ Contract ระหว่างสองเวอร์ชัน |
| `ur test [--ai] [--manifest <ur.toml>] [<file.ur>]` | รันยูนิตเทสต์ `test_*` ในตัว |
| `ur fuzz [--ai] [--iters N] [<file.ur>]` | รัน Fuzzer อัตโนมัติบนฟังก์ชันที่มี Contract เพื่อหา counterexample |
| `ur lock [--ai] [--manifest <ur.toml>]` | สร้าง `ur.lock` และตรวจสอบโควต้า `[dep_caps]` |
| `ur lsp` | เปิด Language Server (LSP) ผ่าน stdio |
| `ur fmt [--check \| --stdout] <file.ur>` | จัดรูปแบบโค้ดให้เป็นมาตรฐานเดียว |
| `ur mcp` | เปิด MCP stdio server (8 เครื่องมือ JSON-RPC 2.0) |

## เชื่อมต่อ AI Agent ผ่าน MCP

```json
{
  "mcpServers": {
    "ur": {
      "command": "/path/to/ur",
      "args": ["mcp"]
    }
  }
}
```

เครื่องมือที่เปิดผ่าน `ur mcp`: `ur_check`, `ur_audit`, `ur_audit_diff`, `ur_fuzz`, `ur_test`, `ur_fmt`, `ur_emit_c` และ `ur_run` (ดูแนวทางสำหรับ AI Agent เพิ่มเติมได้ใน [`AGENTS.md`](https://github.com/dek1billiontoken/ur/blob/main/AGENTS.md))
