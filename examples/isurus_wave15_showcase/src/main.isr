mod isurus_wave15_showcase

// ---- Domain models: Algebraic enums & structs ----

enum OrderTier {
    Standard,
    Priority,
    Enterprise,
}

enum PaymentState {
    Pending,
    Authorized(i64),
    Settled(i64),
    Declined(str),
}

enum OrderEvent {
    Created(i64),
    Payment(PaymentState),
    Flagged(i64),
}

struct Order {
    id: i64,
    sku_count: i64,
    subtotal_cents: i64,
    tier: OrderTier,
    payment: PaymentState,
    region: str,
}

struct ScoreResult {
    order_id: i64,
    score: i64,
    label: str,
}

// ---- Traits, impls & generic bounds ----

trait Scoreable {
    fn base_score(self: Self) -> i64
}

trait Describable {
    fn describe(self: Self) -> str
}

impl Scoreable for Order {
    fn base_score(self: Order) -> i64 {
        let tier_bonus: i64 = match self.tier {
            OrderTier.Enterprise => 50,
            OrderTier.Priority => 25,
            OrderTier.Standard => 10,
        }
        return self.subtotal_cents / 100 + self.sku_count * 3 + tier_bonus
    }
}

impl Describable for Order {
    fn describe(self: Order) -> str {
        let tier_name: str = match self.tier {
            OrderTier.Enterprise => "enterprise",
            OrderTier.Priority => "priority",
            OrderTier.Standard => "standard",
        }
        return f"order#{self.id}[{tier_name}:{self.region}]"
    }
}

impl Scoreable for ScoreResult {
    fn base_score(self: ScoreResult) -> i64 {
        return self.score
    }
}

impl Describable for ScoreResult {
    fn describe(self: ScoreResult) -> str {
        return f"score#{self.order_id}={self.score}({self.label})"
    }
}

fn pick_higher_score[T: Scoreable + Describable](a: T, b: T) -> T {
    if a.base_score() >= b.base_score() {
        return a
    }
    return b
}

fn format_best[T: Scoreable + Describable](a: T, b: T) -> str {
    let best: T = pick_higher_score(a, b)
    return best.describe()
}

// ---- Nested destructuring, match guards & or-patterns ----

fn classify_payment_event(ev: OrderEvent) -> str {
    let label: str = match ev {
        OrderEvent.Payment(PaymentState.Settled(amt)) if amt >= 50000 => "settled-high-value",
        OrderEvent.Payment(PaymentState.Settled(amt)) if amt > 0 => "settled-standard",
        OrderEvent.Payment(PaymentState.Authorized(amt)) if amt >= 25000 => "auth-review",
        OrderEvent.Payment(PaymentState.Authorized(_)) => "auth-ok",
        OrderEvent.Payment(PaymentState.Declined(reason)) => f"declined:{reason}",
        OrderEvent.Payment(PaymentState.Pending) | OrderEvent.Created(_) => "awaiting-payment",
        OrderEvent.Flagged(code) if code == 403 || code == 451 => "blocked-policy",
        OrderEvent.Flagged(_) => "review-manual",
        _ => "unknown",
    }
    return label
}

fn is_fast_track_tier(tier: OrderTier) -> bool {
    let fast: bool = match tier {
        OrderTier.Priority | OrderTier.Enterprise => true,
        OrderTier.Standard => false,
    }
    return fast
}

fn risk_band_from_code(code: i64) -> str {
    let band: str = match code {
        0 | 1 | 2 => "low",
        3 | 4 | 5 => "medium",
        c if c >= 6 && c <= 9 => "high",
        _ => "critical",
    }
    return band
}

// ---- Result / Option helpers & ? error propagation ----

fn parse_positive_cents(raw: i64) -> res[i64, str] {
    if raw <= 0 {
        return Err("amount must be positive")
    }
    if raw > 100000000 {
        return Err("amount exceeds safety cap")
    }
    return Ok(raw)
}

fn validate_sku_count(count: i64) -> res[i64, str] {
    if count <= 0 {
        return Err("sku_count must be >= 1")
    }
    if count > 500 {
        return Err("sku_count exceeds batch limit")
    }
    return Ok(count)
}

fn compute_net_total(raw_subtotal: i64, sku_count: i64, discount_bps: i64) -> res[i64, str] {
    let subtotal: i64 = parse_positive_cents(raw_subtotal)?
    let valid_skus: i64 = validate_sku_count(sku_count)?
    if discount_bps < 0 || discount_bps > 5000 {
        return Err("discount_bps out of range")
    }
    let discount: i64 = (subtotal * discount_bps) / 10000
    let shipping_fee: i64 = valid_skus * 50
    return Ok(subtotal - discount + shipping_fee)
}

fn lookup_region_sla_ms(region: str) -> opt[i64] {
    if str_eq(region, "ap-southeast-1") {
        return Some(45)
    }
    if str_eq(region, "us-east-1") {
        return Some(80)
    }
    if str_eq(region, "eu-central-1") {
        return Some(95)
    }
    return None
}

fn effective_sla_ms(region: str) -> i64 {
    let maybe_sla: opt[i64] = lookup_region_sla_ms(region)
    return maybe_sla.unwrap_or(200)
}

// ---- Higher-order vec pipelines with capturing closures ----

fn expand_sku_slots(sku_count: i64) -> vec[i64] {
    let mut out: vec[i64] = vec[i64]()
    let mut i: i64 = 1
    while i <= sku_count {
        out.push(i)
        i = i + 1
    }
    return out
}

fn score_pipeline_sum(amounts: vec[i64], min_threshold: i64, multiplier: i64) -> i64 {
    let eligible: vec[i64] = amounts.filter(|a: i64| a >= min_threshold)
    let scaled: vec[i64] = eligible.map(|a: i64| a * multiplier)
    let mut acc: i64 = 0
    for v in scaled {
        acc = acc + v
    }
    return acc
}

fn count_above_threshold(amounts: vec[i64], threshold: i64) -> i64 {
    return amounts.count(|a: i64| a >= threshold)
}

fn find_first_large(amounts: vec[i64], floor: i64) -> opt[i64] {
    return amounts.find(|a: i64| a >= floor)
}

fn flatten_sku_batches(batches: vec[i64]) -> vec[i64] {
    return batches.flat_map(|n: i64| expand_sku_slots(n))
}

// ---- Async fan-out / fan-in scoring pipeline ----

async fn score_order_async(order_id: i64, subtotal_cents: i64, sku_count: i64, tier_bonus: i64) -> i64 {
    let base: i64 = subtotal_cents / 100 + sku_count * 3 + tier_bonus
    return base + (order_id % 5)
}

async fn label_score_async(order_id: i64, score: i64) -> str {
    let mut band: str = "standard"
    if score >= 500 {
        band = "platinum"
    } else if score >= 200 {
        band = "gold"
    }
    return f"ord-{order_id}:{band}"
}

async fn fan_out_score_batch() -> i64 {
    let t1: Task[i64] = spawn score_order_async(101, 45000, 4, 50)
    let t2: Task[i64] = spawn score_order_async(102, 18000, 2, 25)
    let t3: Task[i64] = spawn score_order_async(103, 9500, 1, 10)
    let t4: Task[i64] = spawn score_order_async(104, 62000, 6, 50)

    let s1: i64 = await t1
    let s2: i64 = await t2
    let s3: i64 = await t3
    let s4: i64 = await t4
    return s1 + s2 + s3 + s4
}

// ---- Entrypoint ----

pub fn main() uses [IO] {
    let o1: Order = Order {
        id: 101,
        sku_count: 4,
        subtotal_cents: 45000,
        tier: OrderTier.Enterprise,
        payment: PaymentState.Settled(45000),
        region: "ap-southeast-1",
    }
    let o2: Order = Order {
        id: 102,
        sku_count: 2,
        subtotal_cents: 18000,
        tier: OrderTier.Priority,
        payment: PaymentState.Authorized(18000),
        region: "us-east-1",
    }

    let best_desc: str = format_best(o1, o2)
    let ev_label: str = classify_payment_event(OrderEvent.Payment(PaymentState.Settled(55000)))
    let sla: i64 = effective_sla_ms("ap-southeast-1")

    let mut amounts: vec[i64] = vec[i64]()
    amounts.push(120)
    amounts.push(350)
    amounts.push(80)
    amounts.push(510)
    let pipeline_total: i64 = score_pipeline_sum(amounts, 200, 2)
    let net_res: res[i64, str] = compute_net_total(45000, 4, 500)
    let net_val: i64 = net_res.unwrap_or(0)

    let batch_score: i64 = await fan_out_score_batch()
    let l1: str = await label_score_async(101, 513)

    print(f"best={best_desc}")
    print(f"event={ev_label} sla_ms={sla}")
    print(f"pipeline_total={pipeline_total} net_cents={net_val}")
    print(f"async_batch_score={batch_score} label={l1}")
}

// ---- Automated Tests (run via `isurus test`) ----

fn test_traits_and_generic_bounds() {
    let o1: Order = Order {
        id: 1,
        sku_count: 2,
        subtotal_cents: 10000,
        tier: OrderTier.Standard,
        payment: PaymentState.Pending,
        region: "ap-southeast-1",
    }
    let o2: Order = Order {
        id: 2,
        sku_count: 5,
        subtotal_cents: 30000,
        tier: OrderTier.Enterprise,
        payment: PaymentState.Settled(30000),
        region: "us-east-1",
    }
    assert(o1.base_score() == 116)
    assert(o2.base_score() == 365)
    assert(str_eq(format_best(o1, o2), "order#2[enterprise:us-east-1]"))

    let sr1: ScoreResult = ScoreResult { order_id: 1, score: 116, label: "std" }
    let sr2: ScoreResult = ScoreResult { order_id: 2, score: 365, label: "ent" }
    assert(sr1.base_score() == 116)
    assert(sr2.base_score() == 365)
    assert(str_eq(sr2.describe(), "score#2=365(ent)"))
}

fn test_enum_destructuring_guards_and_or_patterns() {
    assert(str_eq(classify_payment_event(OrderEvent.Payment(PaymentState.Settled(60000))), "settled-high-value"))
    assert(str_eq(classify_payment_event(OrderEvent.Payment(PaymentState.Settled(1200))), "settled-standard"))
    assert(str_eq(classify_payment_event(OrderEvent.Payment(PaymentState.Authorized(30000))), "auth-review"))
    assert(str_eq(classify_payment_event(OrderEvent.Payment(PaymentState.Authorized(500))), "auth-ok"))
    assert(str_eq(classify_payment_event(OrderEvent.Payment(PaymentState.Pending)), "awaiting-payment"))
    assert(str_eq(classify_payment_event(OrderEvent.Created(7)), "awaiting-payment"))
    assert(str_eq(classify_payment_event(OrderEvent.Flagged(403)), "blocked-policy"))
    assert(str_eq(classify_payment_event(OrderEvent.Flagged(451)), "blocked-policy"))
    assert(str_eq(classify_payment_event(OrderEvent.Flagged(999)), "review-manual"))
    assert(is_fast_track_tier(OrderTier.Priority))
    assert(is_fast_track_tier(OrderTier.Enterprise))
    assert(!is_fast_track_tier(OrderTier.Standard))
    assert(str_eq(risk_band_from_code(2), "low"))
    assert(str_eq(risk_band_from_code(4), "medium"))
    assert(str_eq(risk_band_from_code(8), "high"))
    assert(str_eq(risk_band_from_code(15), "critical"))
}

fn test_closures_and_vec_pipelines() {
    let mut amounts: vec[i64] = vec[i64]()
    amounts.push(120)
    amounts.push(350)
    amounts.push(80)
    amounts.push(510)
    amounts.push(200)

    assert(score_pipeline_sum(amounts, 200, 3) == 3180)
    assert(count_above_threshold(amounts, 300) == 2)
    let first_big: opt[i64] = find_first_large(amounts, 300)
    assert(first_big.is_some())
    assert(first_big.unwrap_or(0) == 350)

    let mut batches: vec[i64] = vec[i64]()
    batches.push(2)
    batches.push(3)
    batches.push(1)
    let expanded: vec[i64] = flatten_sku_batches(batches)
    assert(expanded.len() == 6)
}

fn test_error_propagation_and_option_helpers() {
    let ok_res: res[i64, str] = compute_net_total(45000, 4, 500)
    assert(ok_res.is_ok())
    assert(ok_res.unwrap_or(0) == 42950)

    let bad_amt: res[i64, str] = compute_net_total(-10, 2, 0)
    assert(bad_amt.is_err())

    let bad_sku: res[i64, str] = compute_net_total(1000, 0, 0)
    assert(bad_sku.is_err())

    let bad_disc: res[i64, str] = compute_net_total(1000, 1, 9000)
    assert(bad_disc.is_err())

    assert(effective_sla_ms("ap-southeast-1") == 45)
    assert(effective_sla_ms("eu-central-1") == 95)
    assert(effective_sla_ms("unknown-region") == 200)
}

fn test_async_fan_out_fan_in_scoring() {
    let t1: Task[i64] = spawn score_order_async(101, 45000, 4, 50)
    let t2: Task[i64] = spawn score_order_async(102, 18000, 2, 25)
    let t3: Task[i64] = spawn score_order_async(103, 9500, 1, 10)
    let t4: Task[i64] = spawn score_order_async(104, 62000, 6, 50)

    let s1: i64 = await t1
    let s2: i64 = await t2
    let s3: i64 = await t3
    let s4: i64 = await t4

    assert(s1 == 513)
    assert(s2 == 213)
    assert(s3 == 111)
    assert(s4 == 692)
    assert((s1 + s2 + s3 + s4) == 1529)

    let lbl_t: Task[str] = spawn label_score_async(101, s1)
    let lbl: str = await lbl_t
    assert(str_eq(lbl, "ord-101:platinum"))
}
