# http_forwarded

Zero-capability (`allow = []`) RFC 7239 `Forwarded` and `X-Forwarded-For` header parser with trusted-proxy right-to-left hop peeling for Isurus.

## Types

- `IpValidationResult { ok: bool, ip: str, version: i64, error: str }`
- `XffResult { ok: bool, client_ip: str, ip_version: i64, hop_count: i64, hops: vec[str], error: str }`
- `ForwardedElement { ok: bool, for_node: str, for_ip: str, for_version: i64, proto: str, host: str, by_node: str, error: str }`
- `ForwardedParseResult { ok: bool, elements: vec[str], count: i64, error: str }`
- `ForwardedClientResult { ok: bool, client_ip: str, ip_version: i64, proto: str, host: str, element_count: i64, error: str }`

## API

- Control & protocol guards:
  - `has_crlf(s) -> bool`
  - `has_control_chars(s) -> bool` (allows printable ASCII `0x20..0x7E` and `\t`; rejects CRLF, other control chars, DEL, and non-ASCII bytes)
  - `is_allowed_proto(proto) -> bool` (case-insensitive allowlist: `http`, `https`)
- IP literal & node validation:
  - `validate_ipv4(s) -> IpValidationResult` (4 decimal octets `0..255`, rejects leading zeros on multi-digit octets)
  - `validate_ipv6_bare(s) -> IpValidationResult` (hex groups, at most one `::`, optional IPv4-mapped tail, rejects zone IDs/brackets)
  - `validate_bracketed_ipv6(s) -> IpValidationResult` (requires `[...]` delimiters, returns bare IPv6 in `.ip`)
  - `validate_ip_literal(s) -> IpValidationResult` (accepts bare IPv4, bare IPv6, or bracketed `[IPv6]`)
  - `validate_node_ip(node) -> IpValidationResult` (RFC 7239 node: IPv4 / IPv4:port / `[IPv6]` / `[IPv6]:port`, rejects unbracketed IPv6 and out-of-range ports)
- `X-Forwarded-For` parsing & hop peeling:
  - `parse_xff_hops(header) -> XffResult` (validates every hop; rejects control chars, empty header, empty hops, and invalid IPs)
  - `extract_xff_client(header, trusted_proxy_hops) -> XffResult` (peels from the right using `client_idx = hop_count - trusted_proxy_hops`; fails closed if `trusted_proxy_hops <= 0` or `hop_count < trusted_proxy_hops`)
- RFC 7239 `Forwarded` parsing & hop peeling:
  - `parse_forwarded_element(raw_elem) -> ForwardedElement` (parses a single element's `for=`, `proto=`, `host=`, `by=` parameters)
  - `parse_forwarded(header) -> ForwardedParseResult` (validates all elements and returns trimmed element strings; quote-aware splitting, `\"`/`\\` unescaping, duplicate-key rejection, `proto` allowlist, and host validation)
  - `extract_forwarded_client(header, trusted_proxy_hops) -> ForwardedClientResult` (peels from the right using `client_idx = count - trusted_proxy_hops`; fails closed if `for=` is missing on the selected element)

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
