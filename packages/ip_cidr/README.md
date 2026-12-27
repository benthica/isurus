# ip_cidr

Zero-capability (`allow = []`) IPv4 CIDR block parser, overflow-safe containment matcher, allowlist/denylist evaluator, and private/metadata SSRF-guard classifier for Isurus.

## Types

- `Ipv4ParseResult { ok: bool, ip: str, value: i64, octets: vec[i64], error: str }`
- `CidrParseResult { ok: bool, cidr: str, network: i64, broadcast: i64, prefix: i64, mask: i64, error: str }`
- `IpMatchResult { ok: bool, matched: bool, matched_cidr: str, error: str }`
- `SsrfPolicyResult { ok: bool, allowed: bool, reason: str, error: str }`
- `IpClassResult { ok: bool, ip: str, value: i64, is_loopback: bool, is_rfc1918_private: bool, is_link_local_metadata: bool, is_unspecified: bool, is_multicast: bool, is_public_routable: bool, error: str }`

## API

- Strict IPv4 parsing:
  - `parse_ipv4(s) -> Ipv4ParseResult` (4 decimal octets `0..255`; rejects leading zeros on multi-digit octets, signs, whitespace, control/non-ASCII chars, and out-of-range values)
  - `is_valid_ipv4(s) -> bool`
- CIDR parsing & mask helpers:
  - `prefix_to_mask(prefix) -> i64` (`0..32`, returns `-1` if out of range)
  - `parse_cidr(s) -> CidrParseResult` (strict `a.b.c.d/prefix` with `0..32`; rejects leading zeros on multi-digit prefix lengths; overflow-safe `i64` arithmetic via `block_size = 2^(32 - prefix)`)
- Containment matching:
  - `ip_value_in_cidr(ip_val, cidr) -> bool`
  - `ip_in_cidr(ip, cidr_str) -> bool` (fail-closed)
  - `ip_in_cidr_checked(ip, cidr_str) -> IpMatchResult`
- Allowlist / denylist evaluation:
  - `match_any_cidr(ip, cidrs) -> IpMatchResult` (fails closed on invalid IP or CIDR entry)
  - `is_ip_allowed(ip, allowlist, denylist) -> SsrfPolicyResult` (denylist takes precedence; non-empty allowlist must match)
- SSRF classification helpers (all fail closed to `false` on invalid IPv4):
  - `is_unspecified(ip) -> bool` (`0.0.0.0/8`)
  - `is_loopback(ip) -> bool` (`127.0.0.0/8`)
  - `is_rfc1918_private(ip) -> bool` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - `is_link_local_metadata(ip) -> bool` (`169.254.0.0/16`)
  - `is_cgnat(ip) -> bool` (`100.64.0.0/10`)
  - `is_multicast(ip) -> bool` (`224.0.0.0/4`)
  - `is_reserved(ip) -> bool` (`240.0.0.0/4`, includes `255.255.255.255`)
  - `is_public_routable(ip) -> bool` (valid IPv4 excluding all categories above)
  - `classify_ipv4(ip) -> IpClassResult`
  - `check_ssrf_target(ip) -> SsrfPolicyResult`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
