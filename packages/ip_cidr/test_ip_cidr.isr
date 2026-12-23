mod test_ip_cidr

import lib

pub fn test_parse_ipv4_valid() -> bool uses [] {
    let a = parse_ipv4("0.0.0.0")
    let b = parse_ipv4("127.0.0.1")
    let c = parse_ipv4("192.168.1.42")
    let d = parse_ipv4("255.255.255.255")
    return a.ok && a.value == 0 && a.octets.len() == 4
        && b.ok && b.value == 2130706433
        && c.ok && c.octets[0] == 192 && c.octets[1] == 168 && c.octets[2] == 1 && c.octets[3] == 42
        && d.ok && d.value == 4294967295
        && is_valid_ipv4("8.8.8.8")
}

pub fn test_parse_ipv4_rejects_malformed_and_leading_zeros() -> bool uses [] {
    let empty = parse_ipv4("")
    let too_short = parse_ipv4("10.0.0")
    let too_long = parse_ipv4("10.0.0.1.2")
    let lead1 = parse_ipv4("01.2.3.4")
    let lead2 = parse_ipv4("192.168.00.1")
    let lead3 = parse_ipv4("10.0.0.01")
    let overflow = parse_ipv4("256.0.0.1")
    let overflow2 = parse_ipv4("10.0.0.999")
    let neg = parse_ipv4("-1.0.0.0")
    let plus = parse_ipv4("+1.0.0.0")
    let space = parse_ipv4(" 10.0.0.1")
    let trail = parse_ipv4("10.0.0.1 ")
    let alpha = parse_ipv4("10.0.0.a")
    let empty_oct = parse_ipv4("10..0.1")

    return !empty.ok && str_eq(empty.error, "empty_ip")
        && !too_short.ok && str_eq(too_short.error, "invalid_ipv4_format")
        && !too_long.ok && str_eq(too_long.error, "invalid_ipv4_format")
        && !lead1.ok && str_eq(lead1.error, "leading_zero_octet")
        && !lead2.ok && str_eq(lead2.error, "leading_zero_octet")
        && !lead3.ok && str_eq(lead3.error, "leading_zero_octet")
        && !overflow.ok && str_eq(overflow.error, "ipv4_octet_overflow")
        && !overflow2.ok && str_eq(overflow2.error, "ipv4_octet_overflow")
        && !neg.ok
        && !plus.ok
        && !space.ok
        && !trail.ok
        && !alpha.ok
        && !empty_oct.ok
        && !is_valid_ipv4("010.0.0.1")
}

pub fn test_parse_cidr_valid_and_prefix_bounds() -> bool uses [] {
    let all = parse_cidr("0.0.0.0/0")
    let single = parse_cidr("192.0.2.10/32")
    let c24 = parse_cidr("10.20.30.45/24")
    let c12 = parse_cidr("172.16.5.9/12")

    return all.ok && all.prefix == 0 && all.network == 0 && all.broadcast == 4294967295 && all.mask == 0
        && single.ok && single.prefix == 32 && single.network == single.broadcast && single.mask == 4294967295
        && c24.ok && c24.prefix == 24 && c24.network == 169090560 && c24.broadcast == 169090815 && c24.mask == 4294967040
        && c12.ok && c12.network == 2886729728 && c12.broadcast == 2887778303
        && prefix_to_mask(0) == 0
        && prefix_to_mask(8) == 4278190080
        && prefix_to_mask(16) == 4294901760
        && prefix_to_mask(24) == 4294967040
        && prefix_to_mask(32) == 4294967295
        && prefix_to_mask(-1) == -1
        && prefix_to_mask(33) == -1
}

pub fn test_parse_cidr_rejects_invalid() -> bool uses [] {
    let empty = parse_cidr("")
    let no_slash = parse_cidr("10.0.0.0")
    let two_slash = parse_cidr("10.0.0.0/8/16")
    let bad_ip = parse_cidr("010.0.0.0/8")
    let empty_p = parse_cidr("10.0.0.0/")
    let lead_p = parse_cidr("10.0.0.0/08")
    let over_p = parse_cidr("10.0.0.0/33")
    let neg_p = parse_cidr("10.0.0.0/-1")
    let alpha_p = parse_cidr("10.0.0.0/ab")
    let huge_p = parse_cidr("10.0.0.0/100")

    return !empty.ok && str_eq(empty.error, "empty_cidr")
        && !no_slash.ok && str_eq(no_slash.error, "invalid_cidr_format")
        && !two_slash.ok && str_eq(two_slash.error, "invalid_cidr_format")
        && !bad_ip.ok && str_eq(bad_ip.error, "leading_zero_octet")
        && !empty_p.ok && str_eq(empty_p.error, "invalid_prefix")
        && !lead_p.ok && str_eq(lead_p.error, "leading_zero_prefix")
        && !over_p.ok && str_eq(over_p.error, "prefix_out_of_range")
        && !neg_p.ok
        && !alpha_p.ok
        && !huge_p.ok
}

pub fn test_ip_in_cidr_overflow_safe_boundaries() -> bool uses [] {
    let chk_ok = ip_in_cidr_checked("192.168.1.255", "192.168.1.0/24")
    let chk_no = ip_in_cidr_checked("192.168.2.0", "192.168.1.0/24")
    let chk_err = ip_in_cidr_checked("bad", "192.168.1.0/24")

    return ip_in_cidr("0.0.0.0", "0.0.0.0/0")
        && ip_in_cidr("255.255.255.255", "0.0.0.0/0")
        && ip_in_cidr("255.255.255.255", "255.255.255.255/32")
        && !ip_in_cidr("255.255.255.254", "255.255.255.255/32")
        && ip_in_cidr("172.16.0.0", "172.16.0.0/12")
        && ip_in_cidr("172.31.255.255", "172.16.0.0/12")
        && !ip_in_cidr("172.15.255.255", "172.16.0.0/12")
        && !ip_in_cidr("172.32.0.0", "172.16.0.0/12")
        && ip_in_cidr("10.5.6.7", "10.0.0.0/8")
        && !ip_in_cidr("11.0.0.0", "10.0.0.0/8")
        && !ip_in_cidr("010.0.0.1", "10.0.0.0/8")
        && !ip_in_cidr("10.0.0.1", "10.0.0.0/33")
        && chk_ok.ok && chk_ok.matched && str_eq(chk_ok.matched_cidr, "192.168.1.0/24")
        && chk_no.ok && !chk_no.matched
        && !chk_err.ok
}

pub fn test_allowlist_and_denylist_evaluation() -> bool uses [] {
    let allow: vec[str] = ["198.51.100.0/24", "203.0.113.0/24"]
    let deny: vec[str] = ["198.51.100.128/25", "169.254.0.0/16"]
    let empty_list: vec[str] = []
    let bad_list: vec[str] = ["10.0.0.0/99"]

    let ok_allowed = is_ip_allowed("198.51.100.10", allow, deny)
    let deny_wins = is_ip_allowed("198.51.100.200", allow, deny)
    let not_in_allow = is_ip_allowed("8.8.8.8", allow, deny)
    let only_deny_ok = is_ip_allowed("8.8.8.8", empty_list, deny)
    let only_deny_hit = is_ip_allowed("169.254.169.254", empty_list, deny)
    let bad_allow = is_ip_allowed("8.8.8.8", bad_list, empty_list)
    let bad_deny = is_ip_allowed("8.8.8.8", empty_list, bad_list)
    let bad_ip = is_ip_allowed("08.8.8.8", allow, deny)

    return ok_allowed.ok && ok_allowed.allowed && str_eq(ok_allowed.reason, "allowed")
        && deny_wins.ok && !deny_wins.allowed && str_eq(deny_wins.reason, "denied_by_cidr")
        && not_in_allow.ok && !not_in_allow.allowed && str_eq(not_in_allow.reason, "not_in_allowlist")
        && only_deny_ok.ok && only_deny_ok.allowed
        && only_deny_hit.ok && !only_deny_hit.allowed && str_eq(only_deny_hit.reason, "denied_by_cidr")
        && !bad_allow.ok && !bad_allow.allowed
        && !bad_deny.ok && !bad_deny.allowed
        && !bad_ip.ok && !bad_ip.allowed
}

pub fn test_ssrf_classification_helpers() -> bool uses [] {
    let cls_meta = classify_ipv4("169.254.169.254")
    let cls_pub = classify_ipv4("8.8.8.8")
    let cls_bad = classify_ipv4("999.1.1.1")

    return is_unspecified("0.0.0.0")
        && is_unspecified("0.255.255.255")
        && !is_unspecified("1.0.0.0")
        && is_loopback("127.0.0.1")
        && is_loopback("127.255.255.254")
        && !is_loopback("128.0.0.1")
        && is_rfc1918_private("10.0.0.1")
        && is_rfc1918_private("172.16.0.1")
        && is_rfc1918_private("172.31.255.254")
        && !is_rfc1918_private("172.32.0.1")
        && is_rfc1918_private("192.168.0.1")
        && is_link_local_metadata("169.254.169.254")
        && is_link_local_metadata("169.254.0.1")
        && !is_link_local_metadata("169.255.0.1")
        && is_multicast("224.0.0.1")
        && is_multicast("239.255.255.255")
        && !is_multicast("240.0.0.0")
        && is_cgnat("100.64.0.1")
        && is_reserved("240.0.0.1")
        && is_reserved("255.255.255.255")
        && is_public_routable("8.8.8.8")
        && is_public_routable("1.1.1.1")
        && !is_public_routable("127.0.0.1")
        && !is_public_routable("10.0.0.1")
        && !is_public_routable("172.16.0.1")
        && !is_public_routable("192.168.1.1")
        && !is_public_routable("169.254.169.254")
        && !is_public_routable("0.0.0.0")
        && !is_public_routable("224.0.0.1")
        && !is_public_routable("100.64.0.1")
        && !is_public_routable("255.255.255.255")
        && !is_public_routable("01.1.1.1")
        && cls_meta.ok && cls_meta.is_link_local_metadata && !cls_meta.is_public_routable
        && cls_pub.ok && cls_pub.is_public_routable && !cls_pub.is_rfc1918_private
        && !cls_bad.ok
}

pub fn test_check_ssrf_target_reasons() -> bool uses [] {
    let g_pub = check_ssrf_target("1.1.1.1")
    let g_unspec = check_ssrf_target("0.0.0.0")
    let g_loop = check_ssrf_target("127.0.0.1")
    let g_meta = check_ssrf_target("169.254.169.254")
    let g_priv = check_ssrf_target("10.1.2.3")
    let g_cgnat = check_ssrf_target("100.64.1.1")
    let g_mcast = check_ssrf_target("224.0.0.1")
    let g_res = check_ssrf_target("240.0.0.1")
    let g_bad = check_ssrf_target("127.00.0.1")

    return g_pub.ok && g_pub.allowed && str_eq(g_pub.reason, "public_routable")
        && g_unspec.ok && !g_unspec.allowed && str_eq(g_unspec.reason, "unspecified")
        && g_loop.ok && !g_loop.allowed && str_eq(g_loop.reason, "loopback")
        && g_meta.ok && !g_meta.allowed && str_eq(g_meta.reason, "link_local_metadata")
        && g_priv.ok && !g_priv.allowed && str_eq(g_priv.reason, "rfc1918_private")
        && g_cgnat.ok && !g_cgnat.allowed && str_eq(g_cgnat.reason, "cgnat")
        && g_mcast.ok && !g_mcast.allowed && str_eq(g_mcast.reason, "multicast")
        && g_res.ok && !g_res.allowed && str_eq(g_res.reason, "reserved")
        && !g_bad.ok && !g_bad.allowed && str_eq(g_bad.reason, "invalid_ip")
}
