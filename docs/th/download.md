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

## ติดตั้งจาก crates.io ด้วย Cargo

เมื่อติดตั้ง Rust แล้ว ให้ติดตั้ง [ur-lang](https://crates.io/crates/ur-lang) ด้วยคำสั่งนี้

```sh
cargo install --locked ur-lang
```

## Homebrew สำหรับ macOS และ Linux

```sh
brew install dek1billiontoken/tap/ur-lang
ur --version
```

[Homebrew tap ของ Ur](https://github.com/dek1billiontoken/homebrew-tap) รองรับทั้ง Intel และ ARM64

## WinGet สำหรับ Windows x64

[Microsoft กำลังตรวจคำขอเพิ่มแพ็กเกจ](https://github.com/microsoft/winget-pkgs/pull/512738) ระหว่างนี้ให้ใช้ไฟล์ ZIP หรือ Cargo เมื่อแพ็กเกจเข้าแค็ตตาล็อกแล้วจึงใช้ `winget install --id UrLang.Ur --exact` ได้

## Visual Studio Code

ดาวน์โหลด [ส่วนขยาย Ur](https://github.com/dek1billiontoken/ur/releases/download/v1.3.1/ur-lang-1.3.1.vsix) และตรวจสอบกับ [ค่า SHA-256 ของ VSIX](https://github.com/dek1billiontoken/ur/releases/download/v1.3.1/ur-lang-1.3.1.vsix.sha256) จากนั้นเปิดโฟลเดอร์ดาวน์โหลดแล้วรันคำสั่งนี้ หรือเลือก **Extensions → Install from VSIX** ใน VS Code

```sh
code --install-extension ur-lang-1.3.1.vsix
```

เปิดไฟล์ `.ur` เพื่อใช้การเน้นสีและโค้ดตัวอย่าง หากต้องการตรวจข้อผิดพลาด ดูข้อมูลเมื่อวางเมาส์ กด F12 หรือจัดรูปแบบ ให้ติดตั้งคอมไพเลอร์แยกด้วย ในพื้นที่ทำงานที่เชื่อถือได้ หาก Ur อยู่นอก PATH ให้ตั้ง `ur.executablePath` เป็นพาธเต็มไปยังไฟล์โปรแกรม แล้วเลือก **Ur: Restart Language Server** จากนั้นลอง **Ur: Check Current File** หรือ **Ur: Audit Current File**

[สร้างโปรเจกต์แรกของคุณ →](./getting-started)
