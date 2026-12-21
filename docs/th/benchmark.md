---
title: ผลทดสอบ Self-Repair
lang: th
alt_url: /benchmark
description: ผลทดสอบการตรวจจับและซ่อมแซมโค้ดอัตโนมัติของ Yant MCP เทียบกับ rustc บน 10 โจทย์
---

# ผลทดสอบ AI Self-Repair

สคริปต์ [`bench/self_repair_bench.py`](https://github.com/dek1billiontoken/yant/blob/main/bench/self_repair_bench.py) ทดสอบวงจรการตรวจจับและซ่อมแซมโค้ดแบบ deterministic ระหว่าง `yant mcp` (JSON-RPC 2.0) กับ `rustc --error-format=json` บน 10 โจทย์ข้อผิดพลาดที่พบบ่อยในโค้ดระดับระบบที่สร้างโดย AI โดย GitHub Actions รันชุดทดสอบนี้ทุกครั้งที่มีการอัปเดตบน `main`

## ผลทดสอบ (v1.0.0+)

| โจทย์ทดสอบ | Yant ตรวจพบ | แก้ตาม Hint ได้ | รอบการแก้ (Yant) | เวลา Yant (ms) | `rustc` ตรวจพบ | ผลลัพธ์ `rustc` | เวลา `rustc` (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `missing_capability` | พบ | ได้ | 1 | 0.2 | ไม่พบ | หลุด (0 errs) | 90.0 |
| `non_exhaustive_match` | พบ | ได้ | 1 | 0.3 | พบ | 1 (ผ่าน) | 93.9 |
| `invalid_try_operator` | พบ | ได้ | 1 | 0.4 | พบ | 1 (ผ่าน) | 99.9 |
| `spawn_outside_scope` | พบ | ได้ | 1 | 0.4 | ไม่พบ | หลุด (0 errs) | 89.6 |
| `policy_violation` | พบ | ได้ | 1 | 0.4 | ไม่พบ | หลุด (0 errs) | 83.4 |
| `contract_postcondition` | พบ | ได้ | 1 | 119.3 | ไม่พบ | หลุด (0 errs) | 60.1 |
| `missing_net_listen` | พบ | ได้ | 1 | 0.3 | ไม่พบ | หลุด (0 errs) | 75.8 |
| `unit_test_assertion_fail` | พบ | ได้ | 1 | 91.7 | ไม่พบ | หลุด (0 errs) | 61.7 |
| `json_opt_unhandled` | พบ | ได้ | 1 | 0.3 | พบ | 1 (ผ่าน) | 88.8 |
| `policy_deny_net_listen` | พบ | ได้ | 1 | 0.3 | ไม่พบ | หลุด (0 errs) | 75.2 |

## สรุปผล

- **จับข้อผิดพลาดอัตโนมัติ**: `yant mcp` จับได้ครบ **10 จาก 10** ส่วน `rustc` จับได้ **3 จาก 10**
- **การซ่อมแซมแบบ Deterministic**: Yant แก้ไขสำเร็จครบทั้ง 10 โจทย์ภายในรอบเดียว (**100%**)
- **เวลารวมทั้งหมด**: Yant ใช้เวลารวม 213.7 ms สำหรับทุกขั้นตอน (check, test, fuzz) เทียบกับ `rustc` ที่ใช้ 818.4 ms (โดย `yant_check` ผ่าน stdio MCP ใช้เวลาเพียง 0.2–0.4 ms ต่อครั้ง)

## รันทดสอบด้วยตัวเอง

```bash
cargo build --release
python3 bench/self_repair_bench.py
```
