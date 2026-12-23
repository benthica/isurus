mod ip_cidr

// Pure zero-capability (`allow = []`) IPv4 CIDR block parser, overflow-safe
// containment matcher, allowlist/denylist evaluator, and SSRF-guard classifier.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - Strict dotted-quad IPv4 parsing (4 decimal octets 0..255; rejects leading
//   zeros on multi-digit octets, signs, whitespace, control/non-ASCII chars)
// - Strict CIDR `a.b.c.d/prefix` parsing (`0..32`; rejects leading zeros on
//   multi-digit prefix lengths and malformed suffixes)
// - Overflow-safe containment arithmetic in signed `i64` (2^32 = 4294967296
//   fits comfortably inside i64 without wraparound or shift UB)
// - Fail-closed allowlist/denylist evaluation (denylist takes precedence)
// - SSRF classification helpers (`is_loopback`, `is_rfc1918_private`,
//   `is_link_local_metadata`, `is_unspecified`, `is_multicast`,
//   `is_public_routable`, plus `is_cgnat` and `is_reserved`)

// ── Public types ──────────────────────────────────────────────────────────────

pub struct Ipv4ParseResult {
    ok: bool,
    ip: str,
    value: i64,
    octets: vec[i64],
    error: str,
}

pub struct CidrParseResult {
    ok: bool,
    cidr: str,
    network: i64,
    broadcast: i64,
    prefix: i64,
    mask: i64,
    error: str,
}

pub struct IpMatchResult {
    ok: bool,
    matched: bool,
    matched_cidr: str,
    error: str,
}

pub struct SsrfPolicyResult {
    ok: bool,
    allowed: bool,
    reason: str,
    error: str,
}

pub struct IpClassResult {
    ok: bool,
    ip: str,
    value: i64,
    is_loopback: bool,
    is_rfc1918_private: bool,
    is_link_local_metadata: bool,
    is_unspecified: bool,
    is_multicast: bool,
    is_public_routable: bool,
    error: str,
}

// ── Low-level pure helpers ────────────────────────────────────────────────────

fn digit_val(ch: str) -> i64
    uses []
{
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

fn split_by_char(s: str, sep: str) -> vec[str]
    uses []
{
    let mut parts: vec[str] = []
    let n = str_len(s)
    let mut start: i64 = 0
    let mut i: i64 = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), sep) {
            parts.push(str_slice(s, start, i))
            start = i + 1
        }
        i = i + 1
    }
    parts.push(str_slice(s, start, n))
    return parts
}

// Computes 2^exp for 0 <= exp <= 32 in signed i64 (max 4294967296).
fn pow2(exp: i64) -> i64
    uses []
{
    let mut res: i64 = 1
    let mut i: i64 = 0
    while i < exp {
        res = res * 2
        i = i + 1
    }
    return res
}

fn ipv4_err(err: str) -> Ipv4ParseResult
    uses []
{
    let empty: vec[i64] = []
    return Ipv4ParseResult {
        ok: false,
        ip: "",
        value: 0,
        octets: empty,
        error: err,
    }
}

fn cidr_err(err: str) -> CidrParseResult
    uses []
{
    return CidrParseResult {
        ok: false,
        cidr: "",
        network: 0,
        broadcast: 0,
        prefix: 0,
        mask: 0,
        error: err,
    }
}

fn match_err(err: str) -> IpMatchResult
    uses []
{
    return IpMatchResult {
        ok: false,
        matched: false,
        matched_cidr: "",
        error: err,
    }
}

// ── Strict IPv4 parsing ───────────────────────────────────────────────────────

// Parses a strict dotted-quad IPv4 literal ("a.b.c.d").
// Rejects empty strings, wrong octet counts, non-digit characters (including
// whitespace, signs, control chars, and non-ASCII), leading zeros on
// multi-digit octets (prevents octal ambiguity), and octets outside 0..255.
pub fn parse_ipv4(s: str) -> Ipv4ParseResult
    uses []
{
    if str_len(s) == 0 {
        return ipv4_err("empty_ip")
    }
    let parts = split_by_char(s, ".")
    if parts.len() != 4 {
        return ipv4_err("invalid_ipv4_format")
    }
    let mut octets: vec[i64] = []
    let mut i: i64 = 0
    while i < 4 {
        let oct = parts[i]
        let olen = str_len(oct)
        if olen == 0 || olen > 3 {
            return ipv4_err("invalid_ipv4_octet")
        }
        if olen > 1 && str_eq(str_slice(oct, 0, 1), "0") {
            return ipv4_err("leading_zero_octet")
        }
        let mut val: i64 = 0
        let mut j: i64 = 0
        while j < olen {
            let d = digit_val(str_slice(oct, j, j + 1))
            if d < 0 {
                return ipv4_err("invalid_ipv4_octet")
            }
            val = (val * 10) + d
            j = j + 1
        }
        if val > 255 {
            return ipv4_err("ipv4_octet_overflow")
        }
        octets.push(val)
        i = i + 1
    }
    let u32_val = (octets[0] * 16777216) + (octets[1] * 65536) + (octets[2] * 256) + octets[3]
    return Ipv4ParseResult {
        ok: true,
        ip: s,
        value: u32_val,
        octets: octets,
        error: "",
    }
}

pub fn is_valid_ipv4(s: str) -> bool
    uses []
{
    let r = parse_ipv4(s)
    return r.ok
}

// ── CIDR parsing ──────────────────────────────────────────────────────────────

// Returns the 32-bit netmask as a non-negative i64 for prefix in 0..32,
// or -1 if prefix is out of range.
pub fn prefix_to_mask(prefix: i64) -> i64
    uses []
{
    if prefix < 0 || prefix > 32 {
        return -1
    }
    let block_size = pow2(32 - prefix)
    return 4294967296 - block_size
}

// Parses a strict IPv4 CIDR block ("a.b.c.d/prefix", prefix in 0..32).
// Computes overflow-safe `network`, `broadcast`, and `mask` in i64 using
// integer division/multiplication by 2^(32 - prefix).
pub fn parse_cidr(s: str) -> CidrParseResult
    uses []
{
    if str_len(s) == 0 {
        return cidr_err("empty_cidr")
    }
    let parts = split_by_char(s, "/")
    if parts.len() != 2 {
        return cidr_err("invalid_cidr_format")
    }
    let ip_res = parse_ipv4(parts[0])
    if !ip_res.ok {
        return cidr_err(ip_res.error)
    }
    let pstr = parts[1]
    let plen = str_len(pstr)
    if plen == 0 || plen > 2 {
        return cidr_err("invalid_prefix")
    }
    if plen > 1 && str_eq(str_slice(pstr, 0, 1), "0") {
        return cidr_err("leading_zero_prefix")
    }
    let mut prefix: i64 = 0
    let mut i: i64 = 0
    while i < plen {
        let d = digit_val(str_slice(pstr, i, i + 1))
        if d < 0 {
            return cidr_err("invalid_prefix")
        }
        prefix = (prefix * 10) + d
        i = i + 1
    }
    if prefix < 0 || prefix > 32 {
        return cidr_err("prefix_out_of_range")
    }
    let block_size = pow2(32 - prefix)
    let mask = 4294967296 - block_size
    let network = (ip_res.value / block_size) * block_size
    let broadcast = network + block_size - 1
    return CidrParseResult {
        ok: true,
        cidr: s,
        network: network,
        broadcast: broadcast,
        prefix: prefix,
        mask: mask,
        error: "",
    }
}

// ── Containment matching ──────────────────────────────────────────────────────

// Overflow-safe containment check for an already-parsed IPv4 integer value.
pub fn ip_value_in_cidr(ip_val: i64, cidr: CidrParseResult) -> bool
    uses []
{
    if !cidr.ok {
        return false
    }
    if ip_val < 0 || ip_val > 4294967295 {
        return false
    }
    return ip_val >= cidr.network && ip_val <= cidr.broadcast
}

// Overflow-safe containment check against an IPv4 CIDR string.
// Fails closed (returns false) on invalid IP or CIDR inputs.
pub fn ip_in_cidr(ip: str, cidr_str: str) -> bool
    uses []
{
    let ip_res = parse_ipv4(ip)
    if !ip_res.ok {
        return false
    }
    let cidr_res = parse_cidr(cidr_str)
    if !cidr_res.ok {
        return false
    }
    return ip_value_in_cidr(ip_res.value, cidr_res)
}

// Checked containment match returning structured error information.
pub fn ip_in_cidr_checked(ip: str, cidr_str: str) -> IpMatchResult
    uses []
{
    let ip_res = parse_ipv4(ip)
    if !ip_res.ok {
        return match_err(ip_res.error)
    }
    let cidr_res = parse_cidr(cidr_str)
    if !cidr_res.ok {
        return match_err(cidr_res.error)
    }
    if ip_value_in_cidr(ip_res.value, cidr_res) {
        return IpMatchResult {
            ok: true,
            matched: true,
            matched_cidr: cidr_str,
            error: "",
        }
    }
    return IpMatchResult {
        ok: true,
        matched: false,
        matched_cidr: "",
        error: "",
    }
}

// ── Allowlist / denylist evaluation ───────────────────────────────────────────

// Matches `ip` against a list of CIDR strings.
// Fails closed if `ip` or any CIDR entry in `cidrs` is invalid.
pub fn match_any_cidr(ip: str, cidrs: vec[str]) -> IpMatchResult
    uses []
{
    let ip_res = parse_ipv4(ip)
    if !ip_res.ok {
        return match_err(ip_res.error)
    }
    let n = cidrs.len()
    let mut i: i64 = 0
    while i < n {
        let cidr_str = cidrs[i]
        let cidr_res = parse_cidr(cidr_str)
        if !cidr_res.ok {
            return match_err(cidr_res.error)
        }
        if ip_value_in_cidr(ip_res.value, cidr_res) {
            return IpMatchResult {
                ok: true,
                matched: true,
                matched_cidr: cidr_str,
                error: "",
            }
        }
        i = i + 1
    }
    return IpMatchResult {
        ok: true,
        matched: false,
        matched_cidr: "",
        error: "",
    }
}

// Evaluates an IPv4 address against optional allowlist and denylist CIDRs.
// Rules (fail-closed):
// 1. Invalid IP or any invalid CIDR in either list -> ok: false, allowed: false.
// 2. Denylist takes precedence over allowlist -> allowed: false, reason: "denied_by_cidr".
// 3. If allowlist is non-empty, IP must match at least one allowlist CIDR.
// 4. Otherwise -> allowed: true, reason: "allowed".
pub fn is_ip_allowed(ip: str, allowlist: vec[str], denylist: vec[str]) -> SsrfPolicyResult
    uses []
{
    let deny_res = match_any_cidr(ip, denylist)
    if !deny_res.ok {
        return SsrfPolicyResult {
            ok: false,
            allowed: false,
            reason: "invalid_input",
            error: deny_res.error,
        }
    }
    if deny_res.matched {
        return SsrfPolicyResult {
            ok: true,
            allowed: false,
            reason: "denied_by_cidr",
            error: "",
        }
    }
    if allowlist.len() > 0 {
        let allow_res = match_any_cidr(ip, allowlist)
        if !allow_res.ok {
            return SsrfPolicyResult {
                ok: false,
                allowed: false,
                reason: "invalid_input",
                error: allow_res.error,
            }
        }
        if !allow_res.matched {
            return SsrfPolicyResult {
                ok: true,
                allowed: false,
                reason: "not_in_allowlist",
                error: "",
            }
        }
    }
    return SsrfPolicyResult {
        ok: true,
        allowed: true,
        reason: "allowed",
        error: "",
    }
}

// ── Classification helpers (SSRF guard) ───────────────────────────────────────

// Internal integer-range helper: [start, end] inclusive.
fn in_range(val: i64, start: i64, end: i64) -> bool
    uses []
{
    return val >= start && val <= end
}

fn value_is_unspecified(val: i64) -> bool
    uses []
{
    // 0.0.0.0/8 (RFC 1122 "this host on this network")
    return in_range(val, 0, 16777215)
}

fn value_is_loopback(val: i64) -> bool
    uses []
{
    // 127.0.0.0/8 (RFC 1122 loopback)
    return in_range(val, 2130706432, 2147483647)
}

fn value_is_rfc1918_private(val: i64) -> bool
    uses []
{
    // 10.0.0.0/8
    if in_range(val, 167772160, 184549375) { return true }
    // 172.16.0.0/12
    if in_range(val, 2886729728, 2887778303) { return true }
    // 192.168.0.0/16
    if in_range(val, 3232235520, 3232301055) { return true }
    return false
}

fn value_is_link_local_metadata(val: i64) -> bool
    uses []
{
    // 169.254.0.0/16 (RFC 3927 link-local & cloud metadata e.g. 169.254.169.254)
    return in_range(val, 2851995648, 2852061183)
}

fn value_is_cgnat(val: i64) -> bool
    uses []
{
    // 100.64.0.0/10 (RFC 6598 carrier-grade NAT shared address space)
    return in_range(val, 1681915904, 1686110207)
}

fn value_is_multicast(val: i64) -> bool
    uses []
{
    // 224.0.0.0/4 (RFC 5771 multicast)
    return in_range(val, 3758096384, 4026531839)
}

fn value_is_reserved(val: i64) -> bool
    uses []
{
    // 240.0.0.0/4 (RFC 1112 reserved for future use, includes 255.255.255.255)
    return in_range(val, 4026531840, 4294967295)
}

fn value_is_public_routable(val: i64) -> bool
    uses []
{
    if val < 0 || val > 4294967295 { return false }
    if value_is_unspecified(val) { return false }
    if value_is_loopback(val) { return false }
    if value_is_rfc1918_private(val) { return false }
    if value_is_link_local_metadata(val) { return false }
    if value_is_cgnat(val) { return false }
    if value_is_multicast(val) { return false }
    if value_is_reserved(val) { return false }
    return true
}

pub fn is_unspecified(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_unspecified(r.value)
}

pub fn is_loopback(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_loopback(r.value)
}

pub fn is_rfc1918_private(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_rfc1918_private(r.value)
}

pub fn is_link_local_metadata(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_link_local_metadata(r.value)
}

pub fn is_cgnat(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_cgnat(r.value)
}

pub fn is_multicast(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_multicast(r.value)
}

pub fn is_reserved(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_reserved(r.value)
}

pub fn is_public_routable(ip: str) -> bool
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok { return false }
    return value_is_public_routable(r.value)
}

// Classifies an IPv4 address across all SSRF-relevant categories in one pass.
pub fn classify_ipv4(ip: str) -> IpClassResult
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok {
        return IpClassResult {
            ok: false,
            ip: "",
            value: 0,
            is_loopback: false,
            is_rfc1918_private: false,
            is_link_local_metadata: false,
            is_unspecified: false,
            is_multicast: false,
            is_public_routable: false,
            error: r.error,
        }
    }
    let v = r.value
    return IpClassResult {
        ok: true,
        ip: r.ip,
        value: v,
        is_loopback: value_is_loopback(v),
        is_rfc1918_private: value_is_rfc1918_private(v),
        is_link_local_metadata: value_is_link_local_metadata(v),
        is_unspecified: value_is_unspecified(v),
        is_multicast: value_is_multicast(v),
        is_public_routable: value_is_public_routable(v),
        error: "",
    }
}

// Fail-closed SSRF guard: permits only strictly valid, publicly routable IPv4
// addresses and returns a specific block reason otherwise.
pub fn check_ssrf_target(ip: str) -> SsrfPolicyResult
    uses []
{
    let r = parse_ipv4(ip)
    if !r.ok {
        return SsrfPolicyResult {
            ok: false,
            allowed: false,
            reason: "invalid_ip",
            error: r.error,
        }
    }
    let v = r.value
    if value_is_unspecified(v) {
        return SsrfPolicyResult { ok: true, allowed: false, reason: "unspecified", error: "" }
    }
    if value_is_loopback(v) {
        return SsrfPolicyResult { ok: true, allowed: false, reason: "loopback", error: "" }
    }
    if value_is_link_local_metadata(v) {
        return SsrfPolicyResult { ok: true, allowed: false, reason: "link_local_metadata", error: "" }
    }
    if value_is_rfc1918_private(v) {
        return SsrfPolicyResult { ok: true, allowed: false, reason: "rfc1918_private", error: "" }
    }
    if value_is_cgnat(v) {
        return SsrfPolicyResult { ok: true, allowed: false, reason: "cgnat", error: "" }
    }
    if value_is_multicast(v) {
        return SsrfPolicyResult { ok: true, allowed: false, reason: "multicast", error: "" }
    }
    if value_is_reserved(v) {
        return SsrfPolicyResult { ok: true, allowed: false, reason: "reserved", error: "" }
    }
    return SsrfPolicyResult {
        ok: true,
        allowed: true,
        reason: "public_routable",
        error: "",
    }
}
