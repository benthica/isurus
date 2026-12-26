mod models

#[derive(Json)]
pub struct Invoice {
    id: str,
    tenant: str,
    amount_cents: i64,
    currency: str,
}

pub fn validate_invoice(inv: Invoice) -> res[Invoice, str] {
    if inv.id.is_empty() || inv.tenant.is_empty() {
        return Err("invoice id and tenant are required")
    }
    if inv.amount_cents <= 0 {
        return Err("amount must be positive")
    }
    if !str_eq(inv.currency, "THB") && !str_eq(inv.currency, "USD") {
        return Err("unsupported currency")
    }
    return Ok(inv)
}
