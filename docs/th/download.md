---
title: ดาวน์โหลด
lang: th
alt_url: /download
description: ดาวน์โหลด Yant สำหรับ Windows, macOS และ Linux หรือติดตั้งผ่าน Cargo
---

# ดาวน์โหลด Yant

[ดาวน์โหลดเวอร์ชันล่าสุดจาก GitHub Releases](https://github.com/dek1billiontoken/yant/releases/latest) หรือ [ทดลองใช้งานบนเบราว์เซอร์ผ่าน Playground](./playground) โดยเลือกไฟล์ให้ตรงกับระบบปฏิบัติการของคุณในหัวข้อ **Assets**

| ระบบปฏิบัติการ | ไฟล์ดาวน์โหลด |
| --- | --- |
| Windows x64 | `yant-windows-x86_64.zip` |
| macOS Apple Silicon (M1–M4) | `yant-macos-arm64.tar.gz` |
| macOS Intel | `yant-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `yant-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `yant-linux-arm64.tar.gz` |

ตรวจสอบค่าแฮช SHA-256 ของไฟล์เทียบกับไฟล์ **SHA256SUMS** ได้ด้วยคำสั่ง `Get-FileHash` (PowerShell บน Windows), `shasum -a 256` (macOS) หรือ `sha256sum` (Linux)

แตกไฟล์แล้วเพิ่มโฟลเดอร์ที่มี `yant` (หรือ `yant.exe`) ลงใน `PATH` จากนั้นเปิดเทอร์มินัลใหม่แล้วทดลองรัน:

```sh
yant --version
yant check hello.yant
yant run hello.yant
```

**การคอมไพล์เป็น Native Binary** ต้องมี C compiler ติดตั้งในเครื่อง — เช่น GCC หรือ Clang บน Linux, Xcode Command Line Tools บน macOS และ Clang, GCC, MSVC หรือ Zig (`zig cc`) บน Windows สามารถกำหนดตัวแปร `CC` เพื่อเลือกคอมไพเลอร์ได้ โดย C runtime (`yant_rt.h`) ฝังมากับตัว `yant` เรียบร้อยแล้ว

## ติดตั้งจาก crates.io ด้วย Cargo

เมื่อติดตั้ง Rust แล้ว ให้ติดตั้ง [yant-lang](https://crates.io/crates/yant-lang) ด้วยคำสั่งนี้

```sh
cargo install --locked yant-lang
```

## Homebrew สำหรับ macOS และ Linux

```sh
brew install dek1billiontoken/tap/yant-lang
yant --version
```

[Homebrew tap ของ Yant](https://github.com/dek1billiontoken/homebrew-tap) รองรับทั้ง Intel และ ARM64

## WinGet สำหรับ Windows x64

[Microsoft กำลังตรวจคำขอเพิ่มแพ็กเกจ](https://github.com/microsoft/winget-pkgs/pull/512738) ระหว่างนี้ให้ใช้ไฟล์ ZIP หรือ Cargo เมื่อแพ็กเกจเข้าแค็ตตาล็อกแล้วจึงใช้ `winget install --id YantLang.Yant --exact` ได้

## Visual Studio Code

ดาวน์โหลด [ส่วนขยาย Yant](https://github.com/dek1billiontoken/yant/releases/download/v1.3.1/yant-lang-1.3.1.vsix) และตรวจสอบกับ [ค่า SHA-256 ของ VSIX](https://github.com/dek1billiontoken/yant/releases/download/v1.3.1/yant-lang-1.3.1.vsix.sha256) จากนั้นเปิดโฟลเดอร์ดาวน์โหลดแล้วรันคำสั่งนี้ หรือเลือก **Extensions → Install from VSIX** ใน VS Code

```sh
code --install-extension yant-lang-1.3.1.vsix
```

เปิดไฟล์ `.yant` เพื่อใช้การเน้นสีและโค้ดตัวอย่าง หากต้องการตรวจข้อผิดพลาด ดูข้อมูลเมื่อวางเมาส์ กด F12 หรือจัดรูปแบบ ให้ติดตั้งคอมไพเลอร์แยกด้วย ในพื้นที่ทำงานที่เชื่อถือได้ หาก Yant อยู่นอก PATH ให้ตั้ง `yant.executablePath` เป็นพาธเต็มไปยังไฟล์โปรแกรม แล้วเลือก **Yant: Restart Language Server** จากนั้นลอง **Yant: Check Current File** หรือ **Yant: Audit Current File**

[สร้างโปรเจกต์แรกของคุณ →](./getting-started)
