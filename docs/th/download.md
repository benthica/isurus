---
title: ดาวน์โหลด
lang: th
alt_url: /download
description: ดาวน์โหลด Ur สำหรับ Windows, macOS และ Linux หรือติดตั้งผ่าน Cargo
---

# ดาวน์โหลด Ur

[ดาวน์โหลดเวอร์ชันล่าสุดจาก GitHub Releases](https://github.com/dek1billiontoken/ur/releases/latest) หรือ [ทดลองใช้งานบนเบราว์เซอร์ผ่าน Playground](./playground) โดยเลือกไฟล์ให้ตรงกับระบบปฏิบัติการของคุณในหัวข้อ **Assets**

| ระบบปฏิบัติการ | ไฟล์ดาวน์โหลด |
| --- | --- |
| Windows x64 | `ur-windows-x86_64.zip` |
| macOS Apple Silicon (M1–M4) | `ur-macos-arm64.tar.gz` |
| macOS Intel | `ur-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `ur-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `ur-linux-arm64.tar.gz` |

ตรวจสอบค่าแฮช SHA-256 ของไฟล์เทียบกับไฟล์ **SHA256SUMS** ได้ด้วยคำสั่ง `Get-FileHash` (PowerShell บน Windows), `shasum -a 256` (macOS) หรือ `sha256sum` (Linux)

แตกไฟล์แล้วเพิ่มโฟลเดอร์ที่มี `ur` (หรือ `ur.exe`) ลงใน `PATH` จากนั้นเปิดเทอร์มินัลใหม่แล้วทดลองรัน:

```sh
ur --version
ur check hello.ur
ur run hello.ur
```

**การคอมไพล์เป็น Native Binary** ต้องมี C compiler ติดตั้งในเครื่อง — เช่น GCC หรือ Clang บน Linux, Xcode Command Line Tools บน macOS และ Clang, GCC, MSVC หรือ Zig (`zig cc`) บน Windows สามารถกำหนดตัวแปร `CC` เพื่อเลือกคอมไพเลอร์ได้ โดย C runtime (`ur_rt.h`) ฝังมากับตัว `ur` เรียบร้อยแล้ว

## ติดตั้งจาก GitHub ด้วย Cargo

หากมี Rust และ Git ติดตั้งอยู่แล้ว สามารถติดตั้งจากซอร์สโค้ดได้ทันที:

```sh
cargo install --locked --git https://github.com/dek1billiontoken/ur.git --tag v1.3.1 ur-lang
```

[สร้างโปรเจกต์แรกของคุณ →](./getting-started)
