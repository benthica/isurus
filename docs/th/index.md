---
title: ภาพรวม
lang: th
alt_url: /
description: ภาษาโปรแกรมมิ่งระดับระบบยุค AI-Native — คอมไพเลอร์ Pure Rust ไร้ dependency ที่คอมไพล์เป็น ISO C99 รองรับ Linux, macOS และ Windows
---

# ให้ AI เขียน 90% มนุษย์ตรวจสอบแค่ 10% ที่สำคัญ

<p class="lead">Yant คือภาษาโปรแกรมมิ่งระดับระบบ (systems programming language) ที่คอมไพล์ด้วยคอมไพเลอร์ Pure Rust แบบไร้ dependency ไปเป็น ISO C99 บน Linux, macOS และ Windows โดยตรวจสอบสิทธิ์การเข้าถึง (capabilities), สัญญาเงื่อนไข (contracts) และความเป็นเจ้าของหน่วยความจำตั้งแต่ตอนคอมไพล์ โดยไม่ต้องเขียน lifetime annotation และไม่มีการหยุดจาก Garbage Collector</p>

<div class="lab-row"><a class="primary-link" href="{{ '/th/download' | relative_url }}">ดาวน์โหลด Yant</a><a href="{{ '/th/playground' | relative_url }}">ลองเล่นใน Playground →</a></div>

<figure class="ratio-figure">
  <div class="ratio-bar" role="img" aria-label="AI เขียน 90 เปอร์เซ็นต์ มนุษย์ตรวจสอบ 10 เปอร์เซ็นต์">
    <div class="ratio-ai">AI เขียน 90% ผ่าน yant mcp</div>
    <div class="ratio-human">ตรวจสอบ 10%</div>
  </div>
  <figcaption class="ratio-caption">ผู้ตรวจสอบที่เป็นมนุษย์ตรวจดูเฉพาะสิทธิ์ (capabilities), โครงสร้างข้อมูล, ซิกเนเจอร์ฟังก์ชันสาธารณะ และเงื่อนไข <code>pre</code>/<code>post</code> ผ่านคำสั่ง <code>yant audit</code></figcaption>
</figure>

## สิ่งที่มนุษย์ต้องตรวจสอบ

แทนที่จะต้องอ่านโค้ดที่ AI สร้างทุกบรรทัด คำสั่ง `yant audit` และ `yant audit --diff` จะดึงเฉพาะขอบเขตความปลอดภัยของโมดูลออกมาให้ดูทันที ได้แก่ สิทธิ์ที่ประกาศใช้ (`uses [...]`), โครงสร้าง `struct`/`enum` และสัญญา `pre`/`post`

```yant
mod safe_service

pub fn clamp_non_neg(x: i64) -> i64
  pre x >= -1000
  post (r) => r >= 0
{
  if x < 0 {
    return 0
  }
  return x
}

pub fn fetch_status(url: str) -> res[str, str] uses [Net.Http] {
  let body = http_get(url)?
  return Ok(body)
}

pub fn main() uses [IO] {
  print_i64(clamp_non_neg(-5))
  print_i64(clamp_non_neg(42))
}
```

## หลักประกันหลักของภาษา

- **Capability ระดับคอมไพเลอร์**: ทุกผลข้างเคียง (`IO`, `FS.Read`, `FS.Write`, `Env`, `Clock`, `Net.Http`, `Net.Listen`, `Proc`) ถูกตรวจสอบแบบส่งต่อทุกชั้น และสามารถจำกัดสิทธิ์ทั้งโปรเจกต์ผ่าน `yant.toml` หรือ `--deny` รวมถึงกำหนด sandbox 4 ด้าน (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`)
- **หน่วยความจำแบบ Perceus Reference Counting**: `vec[T]` และ `map[K, V]` ใช้หน่วยความจำซ้ำแบบ in-place เมื่อถือครองคนเดียว (`rc == 1`), ทำ copy-on-write เมื่อแชร์ (`rc > 1`) และคืนหน่วยความจำตรงเวลาโดยไม่รั่วไหล
- **Structured Concurrency ที่ปลอดภัยจาก Data Race**: `scope { spawn fn(args...) }` รันบน native thread (POSIX pthreads / Win32 threads) และ join อัตโนมัติก่อนออกจากบล็อก (`E209_SPAWN_OUTSIDE_SCOPE`) พร้อมบล็อก handle ที่ไม่ `Send` ตั้งแต่ตอนคอมไพล์ (`E215_NON_SEND_SPAWN_ARG`)
- **Fuzzing อัตโนมัติจาก Contract**: `yant fuzz` สร้าง C99 harness สำหรับฟังก์ชันบริสุทธิ์ที่มี `pre`/`post` และรายงานค่าตัวอย่างที่ทำให้เงื่อนไขล้มเหลว (counterexample) ทันที
- **เข้ารหัสหลังยุคควอนตัมและเสริมความปลอดภัย**: ฝัง NIST FIPS-203 ML-KEM-768 / X-Wing hybrid KEM และ FIPS-204 ML-DSA-65, ตรวจ taint `secret[T]`, `yant_secret_barrier` และโหมด `--hardened` MTD
- **พิสูจน์สัญญาและฟีเจอร์ AI (`v2.7.0`)**: ตรวจสัญญาผ่าน `yant prove --emit-smt2` / Z3, รองรับ `f32`, `tensor[T, ...]` แบบ static shape, WebSocket frames และ streaming stdout
- **MCP Server ในตัว (12 เครื่องมือ)**: `yant mcp` เปิดเครื่องมือ JSON-RPC 2.0 ทั้ง 12 ตัว (`yant_check`, `yant_audit`, `yant_audit_diff`, `yant_fuzz`, `yant_test`, `yant_fmt`, `yant_emit_c`, `yant_run`, `yant_prove`, `yant_context_pack`, `yant_replay`, `yant_trace_diff`) พร้อม `yant lsp` ในตัว

## ระบบนิเวศ Yantna

| Repository | บทบาท | จุดเด่นหลัก |
| :--- | :--- | :--- |
| **[`yantna/yant`](https://github.com/yantna/yant)** | ภาษาและคอมไพเลอร์หลัก (`v2.7.0`) | Pure Rust ไร้ dependency → ISO C99, capabilities, PQC, MCP 12 เครื่องมือ |
| **[`yantna/kala`](https://github.com/yantna/kala)** | เอนจิน ML แบบ deterministic และพิสูจน์ได้ | Pure `uses []`, สัญญา SGD `pre`/`post`, checkpoint BLAKE2b-256 |
| **[`yantna/seabox`](https://github.com/yantna/seabox)** | ระบบนิเวศ ML อัตโนมัติ (`v0.8.0`) | Scout/Healer/Guardian, Dream Mode, Multi-Pod Ocean, Aquarium + WebSocket daemon |
| **[`yantna/sonar`](https://github.com/yantna/sonar)** | ภาษาสื่อสารเสียงเข้ารหัส (`v0.2.0`) | ซอง X-Wing + ML-DSA-65, Honey Encryption decoy, ratchet |
| **[`yantna/showcase`](https://github.com/yantna/showcase)** | แอปอ้างอิงระดับโปรดักชัน | Zero-Trust AI Agent Sandbox และ Honey Encryption Deception Vault |
| **[`yantna/homebrew-tap`](https://github.com/yantna/homebrew-tap)** | ตัวติดตั้ง Homebrew ทางการ | `brew install yantna/tap/yant` |

## ผลทดสอบ AI Self-Repair

รันทดสอบจริงเทียบระหว่าง `yant mcp` กับ `rustc --error-format=json` บน 10 โจทย์ใน [`bench/self_repair_bench.py`](https://github.com/yantna/yant/blob/main/bench/self_repair_bench.py):

| ตัวชี้วัด | Yant (`yant mcp`) | `rustc` |
| --- | --- | --- |
| จับข้อผิดพลาด/ช่องโหว่ได้อัตโนมัติ | 10 / 10 | 3 / 10 |
| อัตราการแก้โค้ดสำเร็จในรอบเดียว | 100% | — |
| เวลารวมในการตรวจ ทดสอบ และ fuzz | 213.7 ms | 818.4 ms |

ดูวิธีติดตั้งและเริ่มสร้างโปรเจกต์ได้ที่ [เริ่มต้นใช้งาน](./getting-started) หรือดูรายละเอียดผลทดสอบที่ [ผลทดสอบ Self-Repair](./benchmark)
