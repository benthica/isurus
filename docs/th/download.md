---
title: ดาวน์โหลด
lang: th
alt_url: /download
description: ดาวน์โหลด Isurus สำหรับ Windows, macOS และ Linux หรือติดตั้งผ่าน Cargo
---

# ดาวน์โหลด Isurus

[ดาวน์โหลดเวอร์ชันล่าสุดจาก GitHub Releases](https://github.com/__ORG_ISURUSNA__/isurus/releases/latest) หรือ [ทดลองใช้งานบนเบราว์เซอร์ผ่าน Playground](./playground) โดยเลือกไฟล์ให้ตรงกับระบบปฏิบัติการของคุณในหัวข้อ **Assets**

| ระบบปฏิบัติการ | ไฟล์ดาวน์โหลด |
| --- | --- |
| Windows x64 | `isurus-windows-x86_64.zip` |
| macOS Apple Silicon (M1–M4) | `isurus-macos-arm64.tar.gz` |
| macOS Intel | `isurus-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `isurus-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `isurus-linux-arm64.tar.gz` |

ตรวจสอบค่าแฮช SHA-256 ของไฟล์เทียบกับไฟล์ **SHA256SUMS** ได้ด้วยคำสั่ง `Get-FileHash` (PowerShell บน Windows), `shasum -a 256` (macOS) หรือ `sha256sum` (Linux)

แตกไฟล์แล้วเพิ่มโฟลเดอร์ที่มี `isurus` (หรือ `isurus.exe`) ลงใน `PATH` จากนั้นเปิดเทอร์มินัลใหม่แล้วทดลองรัน:

```sh
isurus --version
isurus check hello.isr
isurus run hello.isr
```

**การคอมไพล์เป็น Native Binary** ต้องมี C compiler ติดตั้งในเครื่อง — เช่น GCC หรือ Clang บน Linux, Xcode Command Line Tools บน macOS และ Clang, GCC, MSVC หรือ Zig (`zig cc`) บน Windows สามารถกำหนดตัวแปร `CC` เพื่อเลือกคอมไพเลอร์ได้ โดย C runtime (`isurus_rt.h`) ฝังมากับตัว `isurus` เรียบร้อยแล้ว

## ติดตั้งจาก crates.io ด้วย Cargo

เมื่อติดตั้ง Rust แล้ว ให้ติดตั้ง [isurus](https://crates.io/crates/isurus) ด้วยคำสั่งนี้

```sh
cargo install --locked isurus
```

## ตัวติดตั้งบรรทัดเดียวและ GitHub Action

ใช้ [`__ORG_ISURUSNA__/setup-isurus`](https://github.com/__ORG_ISURUSNA__/setup-isurus) พร้อมตรวจสอบค่าแฮช SHA-256 อัตโนมัติ:

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/__ORG_ISURUSNA__/setup-isurus/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/__ORG_ISURUSNA__/setup-isurus/main/install.ps1 | iex
```

ใน GitHub Actions ใช้ `uses: __ORG_ISURUSNA__/setup-isurus@v1`

## Homebrew สำหรับ macOS และ Linux

```sh
brew install __ORG_ISURUSNA__/tap/isurus
isurus --version
```

[Homebrew tap ของ Isurus](https://github.com/__ORG_ISURUSNA__/homebrew-tap) รองรับทั้ง Intel และ ARM64

## Scoop สำหรับ Windows

```powershell
scoop bucket add isurus https://github.com/__ORG_ISURUSNA__/scoop-bucket
scoop install isurus/isurus
isurus --version
```

## WinGet สำหรับ Windows x64

ไฟล์ manifest สำหรับ `2.7.0` อยู่ที่ `packaging/winget/2.7.0/` และผ่านการทดสอบใน CI แล้ว เมื่อเข้าสู่แค็ตตาล็อกแล้วสามารถติดตั้งด้วย `winget install --id IsurusLang.Isurus --exact`

## Visual Studio Code

ดาวน์โหลด [ส่วนขยาย Isurus](https://github.com/__ORG_ISURUSNA__/isurus/releases/download/v1.3.1/isurus-1.3.1.vsix) และตรวจสอบกับ [ค่า SHA-256 ของ VSIX](https://github.com/__ORG_ISURUSNA__/isurus/releases/download/v1.3.1/isurus-1.3.1.vsix.sha256) จากนั้นเปิดโฟลเดอร์ดาวน์โหลดแล้วรันคำสั่งนี้ หรือเลือก **Extensions → Install from VSIX** ใน VS Code

```sh
code --install-extension isurus-1.3.1.vsix
```

เปิดไฟล์ `.isr` เพื่อใช้การเน้นสีและโค้ดตัวอย่าง หากต้องการตรวจข้อผิดพลาด ดูข้อมูลเมื่อวางเมาส์ กด F12 หรือจัดรูปแบบ ให้ติดตั้งคอมไพเลอร์แยกด้วย ในพื้นที่ทำงานที่เชื่อถือได้ หาก Isurus อยู่นอก PATH ให้ตั้ง `isurus.executablePath` เป็นพาธเต็มไปยังไฟล์โปรแกรม แล้วเลือก **Isurus: Restart Language Server** จากนั้นลอง **Isurus: Check Current File** หรือ **Isurus: Audit Current File**

[สร้างโปรเจกต์แรกของคุณ →](./getting-started)
