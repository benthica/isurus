---
title: ผลทดสอบ Self-Repair
lang: th
alt_url: /benchmark
description: ผลทดสอบการตรวจจับและซ่อมแซมโค้ดอัตโนมัติของ Isurus MCP เทียบกับ rustc บน 10 โจทย์
---

# ผลทดสอบ AI Self-Repair

สคริปต์ [`bench/self_repair_bench.py`](https://github.com/__ORG_ISURUSNA__/isurus/blob/main/bench/self_repair_bench.py) ทดสอบวงจรการตรวจจับและซ่อมแซมโค้ดแบบ deterministic ระหว่าง `isurus mcp` (JSON-RPC 2.0) กับ `rustc --error-format=json` บน 10 โจทย์ข้อผิดพลาดที่พบบ่อยในโค้ดระดับระบบที่สร้างโดย AI โดย GitHub Actions รันชุดทดสอบนี้ทุกครั้งที่มีการอัปเดตบน `main`

## ผลทดสอบ (v1.0.0+)

| โจทย์ทดสอบ | Isurus ตรวจพบ | แก้ตาม Hint ได้ | รอบการแก้ (Isurus) | เวลา Isurus (ms) | `rustc` ตรวจพบ | ผลลัพธ์ `rustc` | เวลา `rustc` (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `missing_capability` | พบ | ได้ | 1 | 0.3 | ไม่พบ | หลุด (0 errs) | 111.3 |
| `non_exhaustive_match` | พบ | ได้ | 1 | 0.4 | พบ | 1 (ผ่าน) | 100.2 |
| `invalid_try_operator` | พบ | ได้ | 1 | 0.4 | พบ | 1 (ผ่าน) | 130.6 |
| `spawn_outside_scope` | พบ | ได้ | 1 | 0.4 | ไม่พบ | หลุด (0 errs) | 94.0 |
| `policy_violation` | พบ | ได้ | 1 | 0.4 | ไม่พบ | หลุด (0 errs) | 86.3 |
| `contract_postcondition` | พบ | ได้ | 1 | 175.6 | ไม่พบ | หลุด (0 errs) | 61.3 |
| `missing_net_listen` | พบ | ได้ | 1 | 0.4 | ไม่พบ | หลุด (0 errs) | 75.8 |
| `unit_test_assertion_fail` | พบ | ได้ | 1 | 154.5 | ไม่พบ | หลุด (0 errs) | 63.6 |
| `json_opt_unhandled` | พบ | ได้ | 1 | 0.4 | พบ | 1 (ผ่าน) | 97.1 |
| `policy_deny_net_listen` | พบ | ได้ | 1 | 0.4 | ไม่พบ | หลุด (0 errs) | 85.6 |

## สรุปผล

- **จับข้อผิดพลาดอัตโนมัติ**: `isurus mcp` จับได้ครบ **10 จาก 10** ส่วน `rustc` จับได้ **3 จาก 10**
- **การซ่อมแซมแบบ Deterministic**: Isurus แก้ไขสำเร็จครบทั้ง 10 โจทย์ภายในรอบเดียว (**100%**)
- **เวลารวมทั้งหมด**: Isurus ใช้เวลารวม 333.1 ms สำหรับทุกขั้นตอน (check, test, fuzz) เทียบกับ `rustc` ที่ใช้ 906.1 ms (โดย `isurus_check` ผ่าน stdio MCP ใช้เวลาเพียง 0.3–0.4 ms ต่อครั้ง)

## รันทดสอบด้วยตัวเอง

```bash
cargo build --release
python3 bench/self_repair_bench.py
```
