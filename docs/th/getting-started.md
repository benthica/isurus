---
title: เริ่มต้นใช้งาน
lang: th
alt_url: /getting-started
description: คู่มือติดตั้ง สร้างโปรเจกต์ คำสั่ง CLI และเชื่อมต่อ AI Agent ผ่าน MCP
---

# เริ่มต้นใช้งาน

[ดาวน์โหลด Yant](./download) แล้วเพิ่มไฟล์ปฏิบัติการลงใน `PATH` หรือหากต้องการคอมไพล์จากซอร์สโค้ด ให้ติดตั้ง Rust และ C compiler แล้วรันคำสั่งต่อไปนี้:

```bash
git clone https://github.com/dek1billiontoken/yant.git
cd yant
cargo test --locked --release
cargo install --locked --path .
```

## สร้างโปรเจกต์ใหม่

สร้างโฟลเดอร์โปรเจกต์พร้อมไฟล์ `yant.toml` และ `src/main.yant`:

```bash
yant init my_app
cd my_app
```

ตัวอย่าง `yant.toml` เริ่มต้น:

```toml
[package]
name = "my_app"
version = "0.1.0"
entry = "src/main.yant"

[policy]
allow = ["IO"]
deny = ["Proc", "Net.Http", "FFI"]

[fuzz]
iters = 500
```

เมื่อไม่ได้ระบุชื่อไฟล์ `.yant` ตัว `yant` จะโหลด `./yant.toml` อัตโนมัติ (หรือระบุผ่าน `--manifest <path>`):

```bash
yant check
yant run
yant build --release
yant audit --sarif
yant fuzz --ai
```

## สรุปคำสั่ง CLI

| คำสั่ง | การทำงาน |
| --- | --- |
| `yant init [dir]` | สร้างโครงสร้างโปรเจกต์ `yant.toml` และ `src/main.yant` |
| `yant check [--ai] [--manifest <yant.toml>] [--allow <caps>] [--deny <caps>] [<file.yant>]` | ตรวจสอบ Type, Capability และ Policy |
| `yant run [--release] [--manifest <yant.toml>] [<file.yant>] [-- <args...>]` | คอมไพล์เป็น ISO C99 native binary แล้วรันทันที |
| `yant build [--release] [--manifest <yant.toml>] [<file.yant>] [-o <out>]` | สร้างไฟล์ native binary (`--release` เปิด `-O3 -DNDEBUG`) |
| `yant audit [--sarif] [--manifest <yant.toml>] [<file.yant>]` | แสดงสรุปส่วนที่มนุษย์ต้องตรวจสอบ 10% (หรือส่งออก SARIF 2.1.0 JSON) |
| `yant audit --diff [--ai] <old.yant> <new.yant>` | เปรียบเทียบการเปลี่ยนแปลงของ Capability และ Contract ระหว่างสองเวอร์ชัน |
| `yant test [--ai] [--manifest <yant.toml>] [<file.yant>]` | รันยูนิตเทสต์ `test_*` ในตัว |
| `yant fuzz [--ai] [--iters N] [<file.yant>]` | รัน Fuzzer อัตโนมัติบนฟังก์ชันที่มี Contract เพื่อหา counterexample |
| `yant lock [--ai] [--manifest <yant.toml>]` | สร้าง `yant.lock` และตรวจสอบโควต้า `[dep_caps]` |
| `yant lsp` | เปิด Language Server (LSP) ผ่าน stdio |
| `yant fmt [--check \| --stdout] <file.yant>` | จัดรูปแบบโค้ดให้เป็นมาตรฐานเดียว |
| `yant mcp` | เปิด MCP stdio server (8 เครื่องมือ JSON-RPC 2.0) |

## เชื่อมต่อ AI Agent ผ่าน MCP

```json
{
  "mcpServers": {
    "yant": {
      "command": "/path/to/yant",
      "args": ["mcp"]
    }
  }
}
```

เครื่องมือที่เปิดผ่าน `yant mcp`: `yant_check`, `yant_audit`, `yant_audit_diff`, `yant_fuzz`, `yant_test`, `yant_fmt`, `yant_emit_c` และ `yant_run` (ดูแนวทางสำหรับ AI Agent เพิ่มเติมได้ใน [`AGENTS.md`](https://github.com/dek1billiontoken/yant/blob/main/AGENTS.md))
