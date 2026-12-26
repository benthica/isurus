mod main

import models

pub fn process_invoice(id: str, tenant: str, amount_cents: i64, currency: str) -> res[str, str] {
    let inv = Invoice {
        id: id,
        tenant: tenant,
        amount_cents: amount_cents,
        currency: currency,
    }
    let checked = validate_invoice(inv)?
    return Ok(Invoice_to_json(checked))
}

pub fn test_modular_invoice_pipeline() {
    let ok_res = process_invoice("inv-101", "tenant-bkk", 12500, "THB")
    assert(ok_res.is_ok())
    let body = ok_res.unwrap_or("")
    assert(body.contains("\"id\":\"inv-101\""))
    assert(body.contains("\"currency\":\"THB\""))

    let bad_res = process_invoice("inv-102", "tenant-bkk", -50, "THB")
    assert(bad_res.is_err())
}

pub fn main() uses [IO] {
    let out = process_invoice("inv-2026", "tenant-bkk", 45000, "THB").unwrap_or("error")
    print(out)
}
