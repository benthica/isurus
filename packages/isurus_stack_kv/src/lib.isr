mod isurus_stack_kv

// Native Isurus KV, Cache & Double-Entry Ledger Library
//
// Pure 0-capability package providing:
//   - RESP3 command builder (PING, SET, GET, DEL, INCR, EXPIRE) & response parser
//   - Double-entry ledger validator & banker's rounding fee calculator
//     with compile-time `pre`/`post` balance-conservation contracts
//   - Jump Consistent Hash partition selector (pure Isurus)
//   - Built-in `test_*` unit tests runnable via `isurus test`

// ---------------------------------------------------------------------------
// Internal pure character / integer helpers
// ---------------------------------------------------------------------------

fn is_ascii_digit(ch: str) -> bool {
    return str_eq(ch, "0")
        || str_eq(ch, "1")
        || str_eq(ch, "2")
        || str_eq(ch, "3")
        || str_eq(ch, "4")
        || str_eq(ch, "5")
        || str_eq(ch, "6")
        || str_eq(ch, "7")
        || str_eq(ch, "8")
        || str_eq(ch, "9")
}

fn digit_value(ch: str) -> i64 {
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

fn parse_signed_i64(s: str) -> res[i64, str] {
    let n: i64 = str_len(s)
    if n == 0 {
        return Err("empty integer")
    }
    let mut neg: bool = false
    let mut i: i64 = 0
    let first: str = str_slice(s, 0, 1)
    if str_eq(first, "-") {
        neg = true
        i = 1
    } else if str_eq(first, "+") {
        i = 1
    }
    if i >= n {
        return Err("missing digits in integer")
    }
    let mut acc: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        if !is_ascii_digit(ch) {
            return Err("invalid digit in integer")
        }
        let d: i64 = digit_value(ch)
        if acc > 922337203685477580 {
            return Err("integer overflow")
        }
        if acc == 922337203685477580 && d > 7 {
            return Err("integer overflow")
        }
        acc = acc * 10 + d
        i = i + 1
    }
    if neg {
        return Ok(-acc)
    }
    return Ok(acc)
}

fn find_crlf(s: str, start: i64) -> i64 {
    let n: i64 = str_len(s)
    let mut i: i64 = start
    while i + 1 < n {
        if str_eq(str_slice(s, i, i + 2), "\r\n") {
            return i
        }
        i = i + 1
    }
    return -1
}

fn has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// ---------------------------------------------------------------------------
// 1. RESP3 Command Builder & Response Parser
// ---------------------------------------------------------------------------

pub enum Resp3Value {
    SimpleString(str),
    Error(str),
    Integer(i64),
    BulkString(str),
    Null,
    Boolean(bool),
}

pub fn resp3_encode_bulk(value: str) -> str {
    let n: i64 = str_len(value)
    return f"${n}\r\n{value}\r\n"
}

pub fn resp3_cmd_ping() -> str {
    let b: str = resp3_encode_bulk("PING")
    return f"*1\r\n{b}"
}

pub fn resp3_cmd_get(key: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    let c: str = resp3_encode_bulk("GET")
    let k: str = resp3_encode_bulk(key)
    return Ok(f"*2\r\n{c}{k}")
}

pub fn resp3_cmd_set(key: str, value: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    let c: str = resp3_encode_bulk("SET")
    let k: str = resp3_encode_bulk(key)
    let v: str = resp3_encode_bulk(value)
    return Ok(f"*3\r\n{c}{k}{v}")
}

pub fn resp3_cmd_del(key: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    let c: str = resp3_encode_bulk("DEL")
    let k: str = resp3_encode_bulk(key)
    return Ok(f"*2\r\n{c}{k}")
}

pub fn resp3_cmd_incr(key: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    let c: str = resp3_encode_bulk("INCR")
    let k: str = resp3_encode_bulk(key)
    return Ok(f"*2\r\n{c}{k}")
}

pub fn resp3_cmd_expire(key: str, seconds: i64) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    if seconds <= 0 {
        return Err("expire seconds must be positive")
    }
    let c: str = resp3_encode_bulk("EXPIRE")
    let k: str = resp3_encode_bulk(key)
    let s: str = resp3_encode_bulk(f"{seconds}")
    return Ok(f"*3\r\n{c}{k}{s}")
}

pub fn resp3_parse_response(frame: str) -> res[Resp3Value, str] {
    let n: i64 = str_len(frame)
    if n < 3 {
        return Err("frame too short")
    }
    let prefix: str = str_slice(frame, 0, 1)
    let crlf: i64 = find_crlf(frame, 1)
    if crlf < 0 {
        return Err("missing CRLF terminator")
    }
    let payload: str = str_slice(frame, 1, crlf)

    // Simple String: +OK\r\n
    if str_eq(prefix, "+") {
        if has_crlf(payload) {
            return Err("invalid simple string payload")
        }
        return Ok(Resp3Value.SimpleString(payload))
    }

    // Simple Error: -ERR msg\r\n
    if str_eq(prefix, "-") {
        if has_crlf(payload) {
            return Err("invalid error payload")
        }
        return Ok(Resp3Value.Error(payload))
    }

    // Integer: :42\r\n
    if str_eq(prefix, ":") {
        match parse_signed_i64(payload) {
            Ok(v) => return Ok(Resp3Value.Integer(v)),
            Err(e) => return Err(e),
        }
    }

    // RESP3 Null: _\r\n
    if str_eq(prefix, "_") {
        if str_len(payload) != 0 {
            return Err("invalid null frame")
        }
        return Ok(Resp3Value.Null)
    }

    // RESP3 Boolean: #t\r\n or #f\r\n
    if str_eq(prefix, "#") {
        if str_eq(payload, "t") {
            return Ok(Resp3Value.Boolean(true))
        }
        if str_eq(payload, "f") {
            return Ok(Resp3Value.Boolean(false))
        }
        return Err("invalid boolean frame")
    }

    // Bulk String: $len\r\n<bytes>\r\n or $-1\r\n (Null)
    if str_eq(prefix, "$") {
        match parse_signed_i64(payload) {
            Ok(len) => {
                if len == -1 {
                    return Ok(Resp3Value.Null)
                }
                if len < -1 {
                    return Err("negative bulk string length")
                }
                let start: i64 = crlf + 2
                let end: i64 = start + len
                if end + 2 > n {
                    return Err("truncated bulk string")
                }
                let tail: str = str_slice(frame, end, end + 2)
                if !str_eq(tail, "\r\n") {
                    return Err("missing bulk string trailing CRLF")
                }
                return Ok(Resp3Value.BulkString(str_slice(frame, start, end)))
            }
            Err(e) => return Err(e),
        }
    }

    return Err("unsupported RESP3 prefix")
}

// ---------------------------------------------------------------------------
// 2. Double-Entry Ledger Validator & Banker's Rounding Fee Calculator
// ---------------------------------------------------------------------------

pub struct LedgerLine {
    account: str,
    debit_cents: i64,
    credit_cents: i64,
}

pub struct FeeBreakdown {
    gross_cents: i64,
    fee_cents: i64,
    net_cents: i64,
}

// Round half-to-even (banker's rounding) for non-negative num / positive denom.
#[no_heap]
pub fn bankers_round_div(num: i64, denom: i64) -> i64
    pre num >= 0
    pre denom > 0
    post (r) => r >= 0
{
    let q: i64 = num / denom
    let rem: i64 = num % denom
    let twice_rem: i64 = rem * 2
    if twice_rem > denom {
        return q + 1
    }
    if twice_rem < denom {
        return q
    }
    // Exact tie: round to even quotient
    if (q % 2) != 0 {
        return q + 1
    }
    return q
}

// Compute fee in cents using basis points (1 bps = 0.01%, 10000 bps = 100%)
// with banker's rounding.
#[no_heap]
pub fn compute_fee_bps_bankers(amount_cents: i64, fee_bps: i64) -> i64
    pre amount_cents >= 0 && amount_cents <= 100000000000
    pre fee_bps >= 0 && fee_bps <= 10000
    post (fee) => fee >= 0 && fee <= amount_cents
{
    let fee: i64 = bankers_round_div(amount_cents * fee_bps, 10000)
    if fee > amount_cents {
        return amount_cents
    }
    return fee
}

// Conserves gross_cents = net_cents + fee_cents at compile time.
#[no_heap]
pub fn ledger_net_after_fee(gross_cents: i64, fee_cents: i64) -> i64
    pre gross_cents >= 0
    pre fee_cents >= 0 && fee_cents <= gross_cents
    post (net) => net >= 0 && net + fee_cents == gross_cents
{
    return gross_cents - fee_cents
}

// Compile-time balance conservation check for debit == credit.
#[no_heap]
pub fn ledger_is_balanced(total_debits: i64, total_credits: i64) -> bool
    pre total_debits >= 0
    pre total_credits >= 0
    post (ok) => ok == (total_debits == total_credits)
{
    return total_debits == total_credits
}

// Verify transfer conserves total value across source, destination, and fee account.
#[no_heap]
pub fn ledger_transfer_conserves(
    src_before: i64,
    dst_before: i64,
    fee_before: i64,
    amount: i64,
    fee: i64,
) -> bool
    pre src_before >= 0 && dst_before >= 0 && fee_before >= 0
    pre amount >= 0 && fee >= 0 && fee <= amount
    pre src_before >= amount
    post (ok) => ok == true
{
    let src_after: i64 = src_before - amount
    let dst_after: i64 = dst_before + (amount - fee)
    let fee_after: i64 = fee_before + fee
    return (src_after + dst_after + fee_after) == (src_before + dst_before + fee_before)
}

pub fn calculate_fee_breakdown(gross_cents: i64, fee_bps: i64) -> res[FeeBreakdown, str] {
    if gross_cents < 0 || gross_cents > 100000000000 {
        return Err("gross_cents out of bounds")
    }
    if fee_bps < 0 || fee_bps > 10000 {
        return Err("fee_bps must be in 0..=10000")
    }
    let fee: i64 = compute_fee_bps_bankers(gross_cents, fee_bps)
    let net: i64 = ledger_net_after_fee(gross_cents, fee)
    return Ok(FeeBreakdown {
        gross_cents: gross_cents,
        fee_cents: fee,
        net_cents: net,
    })
}

pub fn validate_ledger_entry(entry_id: str, lines: vec[LedgerLine]) -> res[i64, str] {
    if str_len(str_trim(entry_id)) == 0 {
        return Err("entry_id must not be empty")
    }
    let count: i64 = lines.len()
    if count < 2 {
        return Err("double-entry ledger requires at least 2 lines")
    }
    let mut total_debits: i64 = 0
    let mut total_credits: i64 = 0
    let mut i: i64 = 0
    while i < count {
        let line: LedgerLine = lines[i]
        if str_len(str_trim(line.account)) == 0 {
            return Err("account must not be empty")
        }
        if line.debit_cents < 0 || line.credit_cents < 0 {
            return Err("negative posting amount")
        }
        if line.debit_cents > 0 && line.credit_cents > 0 {
            return Err("posting line cannot have both debit and credit")
        }
        if line.debit_cents == 0 && line.credit_cents == 0 {
            return Err("posting line must be non-zero")
        }
        total_debits = total_debits + line.debit_cents
        total_credits = total_credits + line.credit_cents
        i = i + 1
    }
    if !ledger_is_balanced(total_debits, total_credits) {
        return Err("ledger entry is unbalanced: debits != credits")
    }
    return Ok(total_debits)
}

// ---------------------------------------------------------------------------
// 3. Jump Consistent Hash Partition Selector (Lamping & Veach, 2014)
// ---------------------------------------------------------------------------

// Pure Isurus Jump Consistent Hash mapping a 64-bit unsigned key into [0, num_buckets).
pub fn jump_consistent_hash(key: u64, num_buckets: i64) -> i64
    pre num_buckets > 0 && num_buckets <= 1048576
    post (bucket) => bucket >= 0 && bucket < num_buckets
{
    let mut k: u64 = key
    let mut b: i64 = -1
    let mut j: i64 = 0
    // Avalanche small sequential keys in 32-bit space (overflow-free in u64).
    let mask32: u64 = 4294967295
    k = (k ^ (k >> 32)) & mask32
    k = ((k ^ (k >> 16)) * 73244475) & mask32
    k = ((k ^ (k >> 16)) * 73244475) & mask32
    k = k ^ (k >> 16)
    while j < num_buckets {
        b = j
        k = (k * 1664525 + 1013904223) & mask32
        let shifted: u64 = (k >> 16) + 1
        // Safe overflow-free jump step: (b + 1) * 2^16 / shifted in u64.
        let num: u64 = i64_to_u64(b + 1) * 65536
        let next: u64 = num / shifted
        j = u64_to_i64(next)
    }
    if b < 0 {
        return 0
    }
    if b >= num_buckets {
        return num_buckets - 1
    }
    return b
}

// Deterministic FNV-1a 64-bit string hash helper for partition routing.
pub fn fnv1a_hash_str(s: str) -> u64 {
    let n: i64 = str_len(s)
    let mut h: u64 = 14695981039346656037
    let mut i: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        let b: u64 = i64_to_u64(str_len(ch))
        // Mix a simple byte-derived code from index + char comparisons for pure ASCII keys
        let mut code: u64 = 17 + (b * 31)
        if str_eq(ch, "0") { code = 48 }
        else if str_eq(ch, "1") { code = 49 }
        else if str_eq(ch, "2") { code = 50 }
        else if str_eq(ch, "3") { code = 51 }
        else if str_eq(ch, "4") { code = 52 }
        else if str_eq(ch, "5") { code = 53 }
        else if str_eq(ch, "6") { code = 54 }
        else if str_eq(ch, "7") { code = 55 }
        else if str_eq(ch, "8") { code = 56 }
        else if str_eq(ch, "9") { code = 57 }
        else if str_eq(ch, "a") { code = 97 }
        else if str_eq(ch, "b") { code = 98 }
        else if str_eq(ch, "c") { code = 99 }
        else if str_eq(ch, "d") { code = 100 }
        else if str_eq(ch, "e") { code = 101 }
        else if str_eq(ch, "f") { code = 102 }
        else if str_eq(ch, ":") { code = 58 }
        else if str_eq(ch, "-") { code = 45 }
        else if str_eq(ch, "_") { code = 95 }
        else { code = i64_to_u64((i + 1) * 131) }
        h = (h ^ code) % 2147483647
        h = (h * 16777619) % 2147483647
        i = i + 1
    }
    return h
}

pub fn select_partition_for_key(key: str, num_buckets: i64) -> res[i64, str] {
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if num_buckets <= 0 || num_buckets > 1048576 {
        return Err("num_buckets must be in 1..=1048576")
    }
    let h: u64 = fnv1a_hash_str(key)
    return Ok(jump_consistent_hash(h, num_buckets))
}

// ---------------------------------------------------------------------------
// 4. Built-in Unit Tests (`isurus test`)
// ---------------------------------------------------------------------------

pub fn test_resp3_command_builders() {
    assert_str_eq(resp3_cmd_ping(), "*1\r\n$4\r\nPING\r\n")

    match resp3_cmd_set("acct:1", "1000") {
        Ok(frame) => assert_str_eq(frame, "*3\r\n$3\r\nSET\r\n$6\r\nacct:1\r\n$4\r\n1000\r\n"),
        Err(_e) => assert(false),
    }

    match resp3_cmd_get("acct:1") {
        Ok(frame) => assert_str_eq(frame, "*2\r\n$3\r\nGET\r\n$6\r\nacct:1\r\n"),
        Err(_e) => assert(false),
    }

    match resp3_cmd_del("acct:1") {
        Ok(frame) => assert_str_eq(frame, "*2\r\n$3\r\nDEL\r\n$6\r\nacct:1\r\n"),
        Err(_e) => assert(false),
    }

    match resp3_cmd_incr("seq:tx") {
        Ok(frame) => assert_str_eq(frame, "*2\r\n$4\r\nINCR\r\n$6\r\nseq:tx\r\n"),
        Err(_e) => assert(false),
    }

    match resp3_cmd_expire("sess:abc", 300) {
        Ok(frame) => assert_str_eq(frame, "*3\r\n$6\r\nEXPIRE\r\n$8\r\nsess:abc\r\n$3\r\n300\r\n"),
        Err(_e) => assert(false),
    }

    // Reject CRLF injection and invalid expire TTL
    match resp3_cmd_get("bad\r\nkey") {
        Ok(_v) => assert(false),
        Err(_e) => assert(true),
    }
    match resp3_cmd_expire("sess:abc", 0) {
        Ok(_v) => assert(false),
        Err(_e) => assert(true),
    }
}

pub fn test_resp3_response_parser() {
    match resp3_parse_response("+OK\r\n") {
        Ok(v) => match v {
            Resp3Value.SimpleString(s) => assert_str_eq(s, "OK"),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response("-ERR unknown\r\n") {
        Ok(v) => match v {
            Resp3Value.Error(s) => assert_str_eq(s, "ERR unknown"),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response(":42\r\n") {
        Ok(v) => match v {
            Resp3Value.Integer(n) => assert_eq(n, 42),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response(":-7\r\n") {
        Ok(v) => match v {
            Resp3Value.Integer(n) => assert_eq(n, -7),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response("$5\r\nhello\r\n") {
        Ok(v) => match v {
            Resp3Value.BulkString(s) => assert_str_eq(s, "hello"),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response("$-1\r\n") {
        Ok(v) => match v {
            Resp3Value.Null => assert(true),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response("_\r\n") {
        Ok(v) => match v {
            Resp3Value.Null => assert(true),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response("#t\r\n") {
        Ok(v) => match v {
            Resp3Value.Boolean(b) => assert(b),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    match resp3_parse_response("#f\r\n") {
        Ok(v) => match v {
            Resp3Value.Boolean(b) => assert(!b),
            _ => assert(false),
        },
        Err(_e) => assert(false),
    }

    // Truncated bulk string must fail
    match resp3_parse_response("$10\r\nhi\r\n") {
        Ok(_v) => assert(false),
        Err(_e) => assert(true),
    }
}

pub fn test_bankers_rounding_and_fees() {
    // Ties round to even
    assert_eq(bankers_round_div(1, 2), 0)
    assert_eq(bankers_round_div(3, 2), 2)
    assert_eq(bankers_round_div(5, 2), 2)
    assert_eq(bankers_round_div(7, 2), 4)
    assert_eq(bankers_round_div(25, 10), 2)
    assert_eq(bankers_round_div(35, 10), 4)
    assert_eq(bankers_round_div(100, 3), 33)
    assert_eq(bankers_round_div(200, 3), 67)

    // 250 bps (2.5%) of 1000 cents = 25 cents
    assert_eq(compute_fee_bps_bankers(1000, 250), 25)
    // 50 bps (0.5%) of 100 cents = 0.5 -> tie to even 0
    assert_eq(compute_fee_bps_bankers(100, 50), 0)
    // 50 bps (0.5%) of 300 cents = 1.5 -> tie to even 2
    assert_eq(compute_fee_bps_bankers(300, 50), 2)

    match calculate_fee_breakdown(1000, 250) {
        Ok(fb) => {
            assert_eq(fb.gross_cents, 1000)
            assert_eq(fb.fee_cents, 25)
            assert_eq(fb.net_cents, 975)
            assert_eq(fb.fee_cents + fb.net_cents, fb.gross_cents)
        }
        Err(_e) => assert(false),
    }
}

pub fn test_double_entry_ledger_invariants() {
    assert(ledger_is_balanced(5000, 5000))
    assert(!ledger_is_balanced(5000, 4999))
    assert(ledger_transfer_conserves(10000, 2000, 50, 1500, 25))
    assert_eq(ledger_net_after_fee(1500, 25), 1475)

    let mut balanced = vec[LedgerLine]()
    balanced.push(LedgerLine { account: "cash:alice", debit_cents: 1000, credit_cents: 0 })
    balanced.push(LedgerLine { account: "wallet:bob", debit_cents: 0, credit_cents: 975 })
    balanced.push(LedgerLine { account: "rev:fees", debit_cents: 0, credit_cents: 25 })
    match validate_ledger_entry("tx-001", balanced) {
        Ok(total) => assert_eq(total, 1000),
        Err(_e) => assert(false),
    }

    let mut unbalanced = vec[LedgerLine]()
    unbalanced.push(LedgerLine { account: "cash:alice", debit_cents: 1000, credit_cents: 0 })
    unbalanced.push(LedgerLine { account: "wallet:bob", debit_cents: 0, credit_cents: 900 })
    match validate_ledger_entry("tx-002", unbalanced) {
        Ok(_total) => assert(false),
        Err(_e) => assert(true),
    }

    let mut both_sides = vec[LedgerLine]()
    both_sides.push(LedgerLine { account: "cash:alice", debit_cents: 100, credit_cents: 100 })
    both_sides.push(LedgerLine { account: "wallet:bob", debit_cents: 0, credit_cents: 100 })
    match validate_ledger_entry("tx-003", both_sides) {
        Ok(_total) => assert(false),
        Err(_e) => assert(true),
    }
}

pub fn test_jump_consistent_hash_distribution() {
    // Determinism & bounds check across 256 keys and 8 buckets
    let mut c0: i64 = 0
    let mut c1: i64 = 0
    let mut c2: i64 = 0
    let mut c3: i64 = 0
    let mut c4: i64 = 0
    let mut c5: i64 = 0
    let mut c6: i64 = 0
    let mut c7: i64 = 0
    let mut i: i64 = 0
    while i < 256 {
        let key: u64 = i64_to_u64(i + 1)
        let b: i64 = jump_consistent_hash(key, 8)
        let b2: i64 = jump_consistent_hash(key, 8)
        assert_eq(b, b2)
        assert(b >= 0 && b < 8)
        if b == 0 { c0 = c0 + 1 }
        else if b == 1 { c1 = c1 + 1 }
        else if b == 2 { c2 = c2 + 1 }
        else if b == 3 { c3 = c3 + 1 }
        else if b == 4 { c4 = c4 + 1 }
        else if b == 5 { c5 = c5 + 1 }
        else if b == 6 { c6 = c6 + 1 }
        else if b == 7 { c7 = c7 + 1 }
        i = i + 1
    }
    assert_eq(c0 + c1 + c2 + c3 + c4 + c5 + c6 + c7, 256)
    // Every bucket should receive a meaningful share (ideal = 32; assert >= 12)
    assert(c0 >= 12 && c1 >= 12 && c2 >= 12 && c3 >= 12)
    assert(c4 >= 12 && c5 >= 12 && c6 >= 12 && c7 >= 12)

    // Monotonicity / minimal disruption property when growing 8 -> 9 buckets
    let mut moved: i64 = 0
    let mut k: i64 = 0
    while k < 256 {
        let key: u64 = i64_to_u64(k + 1)
        let old_b: i64 = jump_consistent_hash(key, 8)
        let new_b: i64 = jump_consistent_hash(key, 9)
        if old_b != new_b {
            assert_eq(new_b, 8)
            moved = moved + 1
        }
        k = k + 1
    }
    assert(moved > 0 && moved < 64)

    // String key partition helper
    match select_partition_for_key("acct:1001", 16) {
        Ok(p) => assert(p >= 0 && p < 16),
        Err(_e) => assert(false),
    }
}
