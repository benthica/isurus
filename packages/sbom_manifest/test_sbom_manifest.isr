mod test_sbom_manifest

import lib

pub fn test_package_name_validation() -> bool uses [] {
    return is_valid_package_name("sbom_manifest")
        && is_valid_package_name("http-guard")
        && is_valid_package_name("a")
        && is_valid_package_name("pkg2")
        && !is_valid_package_name("")
        && !is_valid_package_name("BadName")
        && !is_valid_package_name("1pkg")
        && !is_valid_package_name("pkg_")
        && !is_valid_package_name("pkg-")
        && !is_valid_package_name("pkg name")
        && !is_valid_package_name("pkg.name")
        && !is_valid_package_name("pkg\nname")
        && !is_valid_package_name("pkg\rname")
}

pub fn test_semver_validation() -> bool uses [] {
    return is_valid_semver("0.1.0")
        && is_valid_semver("1.23.456")
        && is_valid_semver("2.0.0-alpha.1")
        && is_valid_semver("1.0.0+build.2026")
        && is_valid_semver("1.0.0-rc.1+sha.abc123")
        && !is_valid_semver("")
        && !is_valid_semver("1.2")
        && !is_valid_semver("1.2.3.4")
        && !is_valid_semver("01.2.3")
        && !is_valid_semver("1.02.3")
        && !is_valid_semver("1.2.03")
        && !is_valid_semver("1.2.3-")
        && !is_valid_semver("1.2.3+")
        && !is_valid_semver("1.2.3-01")
        && !is_valid_semver("v1.2.3")
        && !is_valid_semver("1.2.3\r\n")
}

pub fn test_sha256_validation_and_lowercase_normalization() -> bool uses [] {
    let upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
    let lower = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    let norm_upper = normalize_sha256(upper)
    let norm_lower = normalize_sha256(lower)
    let too_short = normalize_sha256("abcdef01")
    let bad_char = normalize_sha256("zzzzzz0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
    let with_prefix = normalize_sha256(str_concat("sha256:", lower))
    let with_crlf = normalize_sha256("abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567\r\n")
    return norm_upper.valid
        && str_eq(norm_upper.digest, lower)
        && norm_lower.valid
        && str_eq(norm_lower.digest, lower)
        && !too_short.valid
        && !bad_char.valid
        && !with_prefix.valid
        && !with_crlf.valid
}

pub fn test_capability_summary_formatting() -> bool uses [] {
    return is_zero_cap("")
        && is_zero_cap("   ")
        && is_zero_cap("[]")
        && is_zero_cap("none")
        && is_zero_cap("NONE")
        && !is_zero_cap("net, fs")
        && str_eq(format_cap_summary(""), "0-cap pure")
        && str_eq(format_cap_summary("[]"), "0-cap pure")
        && str_eq(format_cap_summary("none"), "0-cap pure")
        && str_eq(format_cap_summary(" , , "), "0-cap pure")
        && str_eq(format_cap_summary("net"), "caps: net")
        && str_eq(format_cap_summary("net, fs, env"), "caps: net, fs, env")
        && str_eq(format_cap_summary("  net , , fs  "), "caps: net, fs")
}

pub fn test_spdx_license_allowlist() -> bool uses [] {
    return is_allowed_spdx_license("MIT")
        && is_allowed_spdx_license("Apache-2.0")
        && is_allowed_spdx_license("BSD-3-Clause")
        && is_allowed_spdx_license("MPL-2.0")
        && is_allowed_spdx_license("CC0-1.0")
        && is_allowed_spdx_license("Apache-2.0 OR MIT")
        && !is_allowed_spdx_license("")
        && !is_allowed_spdx_license("mit")
        && !is_allowed_spdx_license("Proprietary")
        && !is_allowed_spdx_license("UNKNOWN-1.0")
        && !is_allowed_spdx_license("MIT\n")
}

pub fn test_cyclonedx_deterministic_json_build() -> bool uses [] {
    let sha_upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
    let sha_lower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    let root = component_new(
        "sbom_manifest",
        "0.1.0",
        sha_upper,
        "MIT",
        "",
        "https://example.com/isurus/sbom_manifest",
    )
    let dep = component_new(
        "json_codec",
        "1.0.2",
        sha_lower,
        "Apache-2.0",
        "fs, net",
        "https://example.com/isurus/json_codec",
    )
    let mut m = sbom_manifest_new(
        SbomFormat.CycloneDx,
        "urn:uuid:00000000-0000-0000-0000-000000000001",
        "2026-12-23T14:00:00Z",
        root,
    )
    m = sbom_add_dependency(m, dep)
    let r1 = build_sbom_json(m)
    let r2 = build_sbom_json(m)
    return r1.ok
        && r2.ok
        && str_eq(r1.json, r2.json)
        && str_contains(r1.json, "\"bomFormat\":\"CycloneDX\"")
        && str_contains(r1.json, "\"specVersion\":\"1.5\"")
        && str_contains(r1.json, "\"purl\":\"pkg:isurus/sbom_manifest@0.1.0\"")
        && str_contains(r1.json, str_concat("\"content\":\"", str_concat(sha_lower, "\"")))
        && str_contains(r1.json, "\"cap_summary\":\"0-cap pure\"")
        && str_contains(r1.json, "\"cap_summary\":\"caps: fs, net\"")
        && m.dependency_count == 1
}

pub fn test_spdx_lite_json_build_and_escaping() -> bool uses [] {
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    let root = component_new(
        "my_pkg",
        "2.1.0",
        sha,
        "Apache-2.0 OR MIT",
        "net",
        "https://example.com/a\"b\\c",
    )
    let m = sbom_manifest_new(
        SbomFormat.SpdxLite,
        "isurus-my_pkg-2.1.0",
        "2026-12-23T14:00:00Z",
        root,
    )
    let res = build_sbom_json(m)
    return res.ok
        && str_contains(res.json, "\"spdxVersion\":\"SPDX-2.3\"")
        && str_contains(res.json, "\"dataLicense\":\"CC0-1.0\"")
        && str_contains(res.json, "\"SPDXID\":\"SPDXRef-DOCUMENT\"")
        && str_contains(res.json, "\"source_url\":\"https://example.com/a\\\"b\\\\c\"")
        && str_contains(res.json, "\"cap_summary\":\"caps: net\"")
}

pub fn test_crlf_rejection_across_fields() -> bool uses [] {
    let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    let bad_url = component_new("pkg_a", "0.1.0", sha, "MIT", "", "https://example.com\r\ninjected")
    let m_bad_url = sbom_manifest_new(SbomFormat.CycloneDx, "sn-1", "2026-12-23T00:00:00Z", bad_url)
    let r1 = build_sbom_json(m_bad_url)

    let ok_comp = component_new("pkg_a", "0.1.0", sha, "MIT", "", "https://example.com")
    let m_bad_sn = sbom_manifest_new(SbomFormat.CycloneDx, "sn-1\r\n", "2026-12-23T00:00:00Z", ok_comp)
    let r2 = build_sbom_json(m_bad_sn)

    let m_bad_ts = sbom_manifest_new(SbomFormat.CycloneDx, "sn-1", "2026-12-23\n00:00:00Z", ok_comp)
    let r3 = build_sbom_json(m_bad_ts)

    let bad_caps = component_new("pkg_a", "0.1.0", sha, "MIT", "net\r\nfs", "https://example.com")
    let m_bad_caps = sbom_manifest_new(SbomFormat.CycloneDx, "sn-1", "2026-12-23T00:00:00Z", bad_caps)
    let r4 = build_sbom_json(m_bad_caps)

    return !r1.ok && !r2.ok && !r3.ok && !r4.ok
}
