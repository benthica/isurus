//! Pure-Rust Semantic Versioning 2.0.0 support for the Isurus package resolver.
//!
//! This module is dependency-free and provides:
//!
//! * [`Version`] — a strict SemVer 2.0.0 version with precedence ordering
//!   (build metadata ignored, as required by the specification).
//! * [`VersionReq`] — npm/Cargo-style requirement matching.
//!
//! # Requirement semantics
//!
//! | Requirement | Meaning |
//! | --- | --- |
//! | `1.2.3` | exactly `1.2.3` |
//! | `=1.2.3` | exactly `1.2.3` |
//! | `^1.2.3` | `>=1.2.3, <2.0.0` |
//! | `^0.2.3` | `>=0.2.3, <0.3.0` |
//! | `^0.0.3` | `>=0.0.3, <0.0.4` |
//! | `~1.2.3` | `>=1.2.3, <1.3.0` |
//! | `~1.2` | `>=1.2.0, <1.3.0` |
//! | `~1` | `>=1.0.0, <2.0.0` |
//! | `*`, `1.*`, `1.2.*`, `1.x`, `1.2.x` | wildcard ranges |
//! | `>=1.2`, `>1.2`, `<2`, `<=2` | partial comparators |
//! | `>=1.0.0, <2.0.0` | comma-separated AND clauses |
//!
//! Bare partials follow npm semantics: `1.2` means `>=1.2.0, <2.0.0` and
//! `1` means `>=1.0.0, <2.0.0`. Comparators over a partial version follow
//! npm as well (`>1.2` is `>=1.3.0`, `<=1.2` is `<1.3.0`).
//!
//! Build metadata is accepted in both versions and requirements but is
//! ignored for matching and ordering. A prerelease version only matches when
//! at least one comparator in the requirement carries a prerelease with the
//! exact same `major.minor.patch` tuple (Cargo/npm behaviour), which prevents
//! prereleases from being selected by ordinary stable ranges.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

/// A parsed SemVer 2.0.0 version.
///
/// `pre` holds the dot-separated prerelease identifiers (empty for a stable
/// release) and `build` holds the raw build metadata without the leading `+`.
#[derive(Debug, Clone)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<String>,
    pub build: Option<String>,
}

impl Version {
    /// Parse a strict SemVer 2.0.0 version string.
    ///
    /// The string must contain exactly three numeric components. A leading
    /// `v` prefix, surrounding whitespace, leading zeros in numeric
    /// components, empty identifiers, and out-of-range numbers are rejected.
    pub fn parse(s: &str) -> Result<Version, String> {
        if s.is_empty() {
            return Err("invalid SemVer: version must not be empty".to_string());
        }
        if s.trim() != s {
            return Err(format!(
                "invalid SemVer '{}': leading or trailing whitespace is not allowed",
                s
            ));
        }

        let (rest, build) = split_build(s)?;
        let (core, pre) = split_prerelease(rest)?;

        let mut nums = [0u64; 3];
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid SemVer '{}': expected MAJOR.MINOR.PATCH, found {} component(s)",
                s,
                parts.len()
            ));
        }
        for (i, part) in parts.iter().enumerate() {
            nums[i] = parse_numeric_component(part, s)?;
        }

        let pre = match pre {
            Some(p) => parse_prerelease_identifiers(p, s)?,
            None => Vec::new(),
        };

        Ok(Version {
            major: nums[0],
            minor: nums[1],
            patch: nums[2],
            pre,
            build,
        })
    }

    /// Compare two versions using SemVer precedence, ignoring build metadata.
    pub fn precedence_cmp(&self, other: &Version) -> Ordering {
        match self.major.cmp(&other.major) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.minor.cmp(&other.minor) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.patch.cmp(&other.patch) {
            Ordering::Equal => {}
            ord => return ord,
        }

        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            // A version without a prerelease has higher precedence.
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                    match compare_prerelease_identifier(a, b) {
                        Ordering::Equal => {}
                        ord => return ord,
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        }
    }

    /// Whether this version carries prerelease identifiers.
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        if let Some(build) = &self.build {
            write!(f, "+{}", build)?;
        }
        Ok(())
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Version::parse(s)
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.precedence_cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.precedence_cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.precedence_cmp(other)
    }
}

// ---------------------------------------------------------------------------
// Requirement
// ---------------------------------------------------------------------------

/// A parsed version requirement, e.g. `^1.2`, `~1.2.3`, `>=1.0, <2.0`.
#[derive(Debug, Clone)]
pub struct VersionReq {
    comparators: Vec<Comparator>,
    raw: String,
}

impl VersionReq {
    /// Parse a requirement. See the module documentation for the grammar.
    pub fn parse(s: &str) -> Result<VersionReq, String> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("requirement must not be empty".to_string());
        }

        let mut comparators = Vec::new();
        for clause in trimmed.split(',') {
            let clause = clause.trim();
            if clause.is_empty() {
                return Err("requirement contains an empty clause".to_string());
            }
            comparators.extend(parse_clause(clause)?);
        }

        Ok(VersionReq {
            comparators,
            raw: trimmed.to_string(),
        })
    }

    /// Whether `v` satisfies this requirement.
    pub fn matches(&self, v: &Version) -> bool {
        // Prerelease opt-in: a prerelease version can only match when some
        // comparator explicitly mentions a prerelease of the same core tuple.
        if v.is_prerelease()
            && !self.comparators.iter().any(|c| {
                !c.version.pre.is_empty()
                    && c.version.major == v.major
                    && c.version.minor == v.minor
                    && c.version.patch == v.patch
            })
        {
            return false;
        }

        self.comparators.iter().all(|c| c.matches(v))
    }
}

impl FromStr for VersionReq {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        VersionReq::parse(s)
    }
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Exact,
    Greater,
    GreaterEq,
    Less,
    LessEq,
}

#[derive(Debug, Clone)]
struct Comparator {
    op: Op,
    version: Version,
}

impl Comparator {
    fn matches(&self, v: &Version) -> bool {
        let ord = v.precedence_cmp(&self.version);
        match self.op {
            Op::Exact => ord == Ordering::Equal,
            Op::Greater => ord == Ordering::Greater,
            Op::GreaterEq => ord != Ordering::Less,
            Op::Less => ord == Ordering::Less,
            Op::LessEq => ord != Ordering::Greater,
        }
    }
}

/// A requirement component that may be partial or contain wildcards.
/// `None` means "wildcard / not specified".
#[derive(Debug, Clone)]
struct PartialVersion {
    major: Option<u64>,
    minor: Option<u64>,
    patch: Option<u64>,
    pre: Vec<String>,
    /// Whether an explicit wildcard token (`*`, `x`, `X`) was present.
    /// A missing trailing component (`1.2`) is partial, not a wildcard.
    wildcard: bool,
}

impl PartialVersion {
    fn has_wildcard(&self) -> bool {
        self.wildcard
    }
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

/// Split an optional `+build` suffix, validating identifier syntax.
fn split_build(s: &str) -> Result<(&str, Option<String>), String> {
    match s.find('+') {
        None => Ok((s, None)),
        Some(i) => {
            let build = &s[i + 1..];
            if build.is_empty() {
                return Err(format!(
                    "invalid SemVer '{}': build metadata must not be empty",
                    s
                ));
            }
            for ident in build.split('.') {
                if ident.is_empty() {
                    return Err(format!(
                        "invalid SemVer '{}': build metadata contains an empty identifier",
                        s
                    ));
                }
                if !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(format!(
                        "invalid SemVer '{}': build metadata identifier '{}' contains invalid characters",
                        s, ident
                    ));
                }
            }
            Ok((&s[..i], Some(build.to_string())))
        }
    }
}

/// Split an optional `-prerelease` suffix off a core version.
fn split_prerelease(s: &str) -> Result<(&str, Option<&str>), String> {
    match s.find('-') {
        None => Ok((s, None)),
        Some(i) => {
            let pre = &s[i + 1..];
            if pre.is_empty() {
                return Err(format!(
                    "invalid version '{}': prerelease must not be empty",
                    s
                ));
            }
            Ok((&s[..i], Some(pre)))
        }
    }
}

fn parse_numeric_component(part: &str, orig: &str) -> Result<u64, String> {
    if part.is_empty() {
        return Err(format!(
            "invalid SemVer '{}': version components must not be empty",
            orig
        ));
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid SemVer '{}': '{}' is not a numeric version component",
            orig, part
        ));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!(
            "invalid SemVer '{}': numeric component '{}' has a leading zero",
            orig, part
        ));
    }
    part.parse::<u64>().map_err(|_| {
        format!(
            "invalid SemVer '{}': numeric component '{}' is out of range (max {})",
            orig,
            part,
            u64::MAX
        )
    })
}

fn parse_prerelease_identifiers(pre: &str, orig: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for ident in pre.split('.') {
        if ident.is_empty() {
            return Err(format!(
                "invalid SemVer '{}': prerelease contains an empty identifier",
                orig
            ));
        }
        if !ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "invalid SemVer '{}': prerelease identifier '{}' contains invalid characters",
                orig, ident
            ));
        }
        if ident.bytes().all(|b| b.is_ascii_digit()) && ident.len() > 1 && ident.starts_with('0') {
            return Err(format!(
                "invalid SemVer '{}': numeric prerelease identifier '{}' has a leading zero",
                orig, ident
            ));
        }
        out.push(ident.to_string());
    }
    Ok(out)
}

fn is_numeric_identifier(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn compare_prerelease_identifier(a: &str, b: &str) -> Ordering {
    match (is_numeric_identifier(a), is_numeric_identifier(b)) {
        (true, true) => {
            // No leading zeros are permitted, so length ordering is numeric
            // ordering and does not overflow for arbitrarily large integers.
            a.len().cmp(&b.len()).then_with(|| a.cmp(b))
        }
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

fn is_wildcard_token(s: &str) -> bool {
    s == "*" || s == "x" || s == "X"
}

/// Parse a (possibly partial or wildcarded) version used inside a requirement.
fn parse_partial(s: &str) -> Result<PartialVersion, String> {
    if s.is_empty() {
        return Err("missing version after operator".to_string());
    }
    if s.trim() != s {
        return Err(format!("unexpected whitespace in version '{}'", s));
    }

    let (rest, build) = split_build(s)?;
    let (core, pre) = split_prerelease(rest)?;

    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() > 3 {
        return Err(format!(
            "version '{}' has too many components (expected 1 to 3)",
            s
        ));
    }

    let mut nums: Vec<Option<u64>> = Vec::with_capacity(parts.len());
    let mut wildcard = false;
    for (i, part) in parts.iter().enumerate() {
        if is_wildcard_token(part) {
            if i + 1 != parts.len() {
                return Err(format!(
                    "wildcard '{}' in '{}' must be the final component",
                    part, s
                ));
            }
            wildcard = true;
            nums.push(None);
        } else {
            nums.push(Some(parse_numeric_component(part, s)?));
        }
    }

    let major = nums.first().copied().flatten();
    let minor = nums.get(1).copied().flatten();
    let patch = nums.get(2).copied().flatten();

    let pre = match pre {
        Some(p) => parse_prerelease_identifiers(p, s)?,
        None => Vec::new(),
    };

    if (!pre.is_empty() || build.is_some()) && patch.is_none() {
        return Err(format!(
            "prerelease/build metadata in '{}' requires a full MAJOR.MINOR.PATCH version",
            s
        ));
    }

    Ok(PartialVersion {
        major,
        minor,
        patch,
        pre,
        wildcard,
    })
}

fn zero(major: u64, minor: u64, patch: u64) -> Version {
    Version {
        major,
        minor,
        patch,
        pre: Vec::new(),
        build: None,
    }
}

fn lower_version(pv: &PartialVersion) -> Version {
    Version {
        major: pv.major.unwrap_or(0),
        minor: pv.minor.unwrap_or(0),
        patch: pv.patch.unwrap_or(0),
        pre: pv.pre.clone(),
        build: None,
    }
}

fn inc(value: u64, what: &str) -> Result<u64, String> {
    value
        .checked_add(1)
        .ok_or_else(|| format!("{} version {} is too large to form a range", what, value))
}

fn ge(v: Version) -> Comparator {
    Comparator {
        op: Op::GreaterEq,
        version: v,
    }
}

fn gt(v: Version) -> Comparator {
    Comparator {
        op: Op::Greater,
        version: v,
    }
}

fn lt(v: Version) -> Comparator {
    Comparator {
        op: Op::Less,
        version: v,
    }
}

fn le(v: Version) -> Comparator {
    Comparator {
        op: Op::LessEq,
        version: v,
    }
}

fn exact(v: Version) -> Comparator {
    Comparator {
        op: Op::Exact,
        version: v,
    }
}

fn parse_clause(clause: &str) -> Result<Vec<Comparator>, String> {
    let (kind, rest) = split_operator(clause);
    let rest = rest.trim_start();
    if rest.is_empty() {
        return Err(format!("operator in '{}' has no version", clause));
    }
    let pv = parse_partial(rest)?;

    match kind {
        ClauseKind::Bare => Ok(expand_bare(&pv)?),
        ClauseKind::Caret => expand_caret(&pv),
        ClauseKind::Tilde => expand_tilde(&pv),
        ClauseKind::Cmp(op) => expand_comparator(op, &pv),
    }
}

enum ClauseKind {
    Bare,
    Caret,
    Tilde,
    Cmp(Op),
}

fn split_operator(clause: &str) -> (ClauseKind, &str) {
    if let Some(rest) = clause.strip_prefix(">=") {
        (ClauseKind::Cmp(Op::GreaterEq), rest)
    } else if let Some(rest) = clause.strip_prefix("<=") {
        (ClauseKind::Cmp(Op::LessEq), rest)
    } else if let Some(rest) = clause.strip_prefix('>') {
        (ClauseKind::Cmp(Op::Greater), rest)
    } else if let Some(rest) = clause.strip_prefix('<') {
        (ClauseKind::Cmp(Op::Less), rest)
    } else if let Some(rest) = clause.strip_prefix('=') {
        (ClauseKind::Cmp(Op::Exact), rest)
    } else if let Some(rest) = clause.strip_prefix('^') {
        (ClauseKind::Caret, rest)
    } else if let Some(rest) = clause.strip_prefix('~') {
        (ClauseKind::Tilde, rest)
    } else {
        (ClauseKind::Bare, clause)
    }
}

/// Bare version, wildcard, or `=` requirement.
///
/// `*` matches any stable version. A bare partial version is an npm-style
/// compatible range (`1` => `>=1.0.0, <2.0.0`, `1.2` => `>=1.2.0, <2.0.0`),
/// while an explicit wildcard pins the preceding component
/// (`1.*` => `>=1.0.0, <2.0.0`, `1.2.*` => `>=1.2.0, <1.3.0`). A full version
/// is exact.
fn expand_bare(pv: &PartialVersion) -> Result<Vec<Comparator>, String> {
    let major = match pv.major {
        None => return Ok(Vec::new()),
        Some(m) => m,
    };
    match (pv.minor, pv.patch) {
        (None, _) => Ok(vec![
            ge(zero(major, 0, 0)),
            lt(zero(inc(major, "major")?, 0, 0)),
        ]),
        (Some(minor), None) => {
            let upper = if pv.has_wildcard() {
                zero(major, inc(minor, "minor")?, 0)
            } else {
                zero(inc(major, "major")?, 0, 0)
            };
            Ok(vec![ge(zero(major, minor, 0)), lt(upper)])
        }
        (Some(_), Some(_)) => Ok(vec![exact(lower_version(pv))]),
    }
}

fn expand_caret(pv: &PartialVersion) -> Result<Vec<Comparator>, String> {
    if pv.has_wildcard() {
        return Err("caret requirements cannot contain wildcards".to_string());
    }
    let major = pv.major.unwrap_or(0);
    let minor = pv.minor.unwrap_or(0);
    let patch = pv.patch.unwrap_or(0);

    let upper = if major > 0 {
        zero(inc(major, "major")?, 0, 0)
    } else {
        match (pv.minor, pv.patch) {
            (None, _) => zero(1, 0, 0),
            (Some(m), None) => zero(0, inc(m, "minor")?, 0),
            (Some(0), Some(p)) => zero(0, 0, inc(p, "patch")?),
            (Some(m), Some(_)) => zero(0, inc(m, "minor")?, 0),
        }
    };

    Ok(vec![
        ge(Version {
            major,
            minor,
            patch,
            pre: pv.pre.clone(),
            build: None,
        }),
        lt(upper),
    ])
}

fn expand_tilde(pv: &PartialVersion) -> Result<Vec<Comparator>, String> {
    if pv.has_wildcard() {
        return Err("tilde requirements cannot contain wildcards".to_string());
    }
    let major = pv.major.unwrap_or(0);
    let minor = pv.minor.unwrap_or(0);
    let patch = pv.patch.unwrap_or(0);

    let upper = match pv.minor {
        None => zero(inc(major, "major")?, 0, 0),
        Some(m) => zero(major, inc(m, "minor")?, 0),
    };

    Ok(vec![
        ge(Version {
            major,
            minor,
            patch,
            pre: pv.pre.clone(),
            build: None,
        }),
        lt(upper),
    ])
}

fn expand_comparator(op: Op, pv: &PartialVersion) -> Result<Vec<Comparator>, String> {
    if pv.has_wildcard() {
        if op == Op::Exact {
            // `=1.*` behaves like the bare wildcard.
            return expand_bare(pv);
        }
        return Err("comparison operators cannot be combined with wildcards".to_string());
    }

    let major = pv.major.unwrap_or(0);
    let minor = pv.minor.unwrap_or(0);
    let patch = pv.patch.unwrap_or(0);

    let full = Version {
        major,
        minor,
        patch,
        pre: pv.pre.clone(),
        build: None,
    };

    match op {
        // `=1.2` follows the same npm-style partial range as bare `1.2`.
        Op::Exact => expand_bare(pv),
        Op::GreaterEq => Ok(vec![ge(full)]),
        Op::Less => {
            if pv.patch.is_some() {
                Ok(vec![lt(full)])
            } else {
                Ok(vec![lt(zero(major, minor, patch))])
            }
        }
        Op::LessEq => {
            if pv.patch.is_some() {
                Ok(vec![le(full)])
            } else if pv.minor.is_some() {
                Ok(vec![lt(zero(major, inc(minor, "minor")?, 0))])
            } else {
                Ok(vec![lt(zero(inc(major, "major")?, 0, 0))])
            }
        }
        Op::Greater => {
            if pv.patch.is_some() {
                Ok(vec![gt(full)])
            } else if pv.minor.is_some() {
                Ok(vec![ge(zero(major, inc(minor, "minor")?, 0))])
            } else {
                Ok(vec![ge(zero(inc(major, "major")?, 0, 0))])
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|e| panic!("failed to parse '{}': {}", s, e))
    }

    fn req(s: &str) -> VersionReq {
        VersionReq::parse(s).unwrap_or_else(|e| panic!("failed to parse req '{}': {}", s, e))
    }

    fn matches(requirement: &str, version: &str) -> bool {
        req(requirement).matches(&v(version))
    }

    // -- Version parsing ---------------------------------------------------

    #[test]
    fn parses_basic_versions() {
        let version = v("1.2.3");
        assert_eq!(version.major, 1);
        assert_eq!(version.minor, 2);
        assert_eq!(version.patch, 3);
        assert!(version.pre.is_empty());
        assert_eq!(version.build, None);

        let version = v("0.0.0-alpha.1+build.5");
        assert_eq!(version.major, 0);
        assert_eq!(version.minor, 0);
        assert_eq!(version.patch, 0);
        assert_eq!(version.pre, vec!["alpha", "1"]);
        assert_eq!(version.build.as_deref(), Some("build.5"));
    }

    #[test]
    fn version_display_roundtrips() {
        for s in [
            "0.0.0",
            "1.2.3",
            "1.2.3-alpha",
            "1.2.3-alpha.1",
            "1.2.3-alpha.1+build.7",
            "10.20.30-rc.1+exp.sha.5114f85",
        ] {
            assert_eq!(v(s).to_string(), s);
        }
    }

    #[test]
    fn parses_large_numeric_components() {
        let version = v("18446744073709551615.0.0");
        assert_eq!(version.major, u64::MAX);
    }

    #[test]
    fn rejects_invalid_versions() {
        for s in [
            "",
            " ",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.-3",
            "1..3",
            "1.2.",
            ".1.2",
            "1.2.3-",
            "1.2.3+",
            "1.2.3-alpha..1",
            "1.2.3-01",
            "1.2.3-alpha_beta",
            "1.2.3+build_meta",
            "1.2.3-+build",
            "v1.2.3",
            " 1.2.3",
            "1.2.3 ",
            "1.2.3 ",
            "18446744073709551616.0.0",
            "+1.2.3",
        ] {
            assert!(
                Version::parse(s).is_err(),
                "expected '{}' to be rejected",
                s
            );
        }
    }

    #[test]
    fn version_from_str_works() {
        let version: Version = "1.2.3-rc.1+build".parse().unwrap();
        assert_eq!(version.to_string(), "1.2.3-rc.1+build");
        assert!("nope".parse::<Version>().is_err());
    }

    // -- Ordering ----------------------------------------------------------

    #[test]
    fn orders_core_versions() {
        assert!(v("1.0.0") < v("2.0.0"));
        assert!(v("2.0.0") < v("2.1.0"));
        assert!(v("2.1.0") < v("2.1.1"));
        assert!(v("1.9.9") < v("1.10.0"));
        assert_eq!(v("1.2.3"), v("1.2.3"));
    }

    #[test]
    fn orders_prereleases_per_spec() {
        let chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in chain.windows(2) {
            assert!(
                v(pair[0]) < v(pair[1]),
                "expected {} < {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn numeric_prerelease_identifiers_compare_numerically() {
        assert!(v("1.0.0-2") < v("1.0.0-10"));
        assert!(v("1.0.0-999999999999999999999") > v("1.0.0-10"));
        assert!(v("1.0.0-1") < v("1.0.0-alpha"));
        assert!(v("1.0.0-alpha") < v("1.0.0-alpha.1"));
        assert!(v("1.0.0-alpha.1") < v("1.0.0-alpha.2"));
    }

    #[test]
    fn build_metadata_is_ignored_for_ordering_and_equality() {
        assert_eq!(v("1.2.3+aaa"), v("1.2.3+zzz"));
        assert_eq!(v("1.2.3+aaa"), v("1.2.3"));
        assert!(!(v("1.2.3+aaa") < v("1.2.3")));
        assert_eq!(v("1.2.3+aaa").cmp(&v("1.2.3+zzz")), Ordering::Equal);
    }

    #[test]
    fn is_prerelease_works() {
        assert!(!v("1.2.3").is_prerelease());
        assert!(!v("1.2.3+build").is_prerelease());
        assert!(v("1.2.3-alpha").is_prerelease());
    }

    // -- Exact / bare partials --------------------------------------------

    #[test]
    fn exact_requirement() {
        assert!(matches("1.2.3", "1.2.3"));
        assert!(matches("=1.2.3", "1.2.3"));
        assert!(!matches("1.2.3", "1.2.4"));
        assert!(!matches("1.2.3", "1.2.2"));
    }

    #[test]
    fn bare_partial_uses_npm_semantics() {
        assert!(matches("1.2", "1.2.0"));
        assert!(matches("1.2", "1.9.9"));
        assert!(!matches("1.2", "1.1.9"));
        assert!(!matches("1.2", "2.0.0"));

        assert!(matches("1", "1.0.0"));
        assert!(matches("1", "1.9.9"));
        assert!(!matches("1", "0.9.9"));
        assert!(!matches("1", "2.0.0"));

        assert!(matches("0", "0.9.9"));
        assert!(!matches("0", "1.0.0"));
    }

    // -- Caret -------------------------------------------------------------

    #[test]
    fn caret_stable_major() {
        assert!(matches("^1.2.3", "1.2.3"));
        assert!(matches("^1.2.3", "1.9.9"));
        assert!(!matches("^1.2.3", "1.2.2"));
        assert!(!matches("^1.2.3", "2.0.0"));
    }

    #[test]
    fn caret_zero_minor() {
        assert!(matches("^0.2.3", "0.2.3"));
        assert!(matches("^0.2.3", "0.2.9"));
        assert!(!matches("^0.2.3", "0.3.0"));
        assert!(!matches("^0.2.3", "0.2.2"));
    }

    #[test]
    fn caret_zero_zero_patch() {
        assert!(matches("^0.0.3", "0.0.3"));
        assert!(!matches("^0.0.3", "0.0.4"));
        assert!(!matches("^0.0.3", "0.1.0"));
    }

    #[test]
    fn caret_partial_versions() {
        assert!(matches("^1", "1.9.9"));
        assert!(!matches("^1", "2.0.0"));
        assert!(matches("^1.2", "1.2.0"));
        assert!(matches("^1.2", "1.9.9"));
        assert!(!matches("^1.2", "1.1.9"));
        assert!(!matches("^1.2", "2.0.0"));

        assert!(matches("^0", "0.9.9"));
        assert!(!matches("^0", "1.0.0"));
        assert!(matches("^0.0", "0.0.9"));
        assert!(!matches("^0.0", "0.1.0"));
        assert!(matches("^0.2", "0.2.9"));
        assert!(!matches("^0.2", "0.3.0"));
    }

    // -- Tilde -------------------------------------------------------------

    #[test]
    fn tilde_requirements() {
        assert!(matches("~1.2.3", "1.2.3"));
        assert!(matches("~1.2.3", "1.2.9"));
        assert!(!matches("~1.2.3", "1.3.0"));
        assert!(!matches("~1.2.3", "1.2.2"));

        assert!(matches("~1.2", "1.2.0"));
        assert!(matches("~1.2", "1.2.9"));
        assert!(!matches("~1.2", "1.3.0"));

        assert!(matches("~1", "1.0.0"));
        assert!(matches("~1", "1.9.9"));
        assert!(!matches("~1", "2.0.0"));

        assert!(matches("~0.2.3", "0.2.9"));
        assert!(!matches("~0.2.3", "0.3.0"));
    }

    // -- Wildcards ---------------------------------------------------------

    #[test]
    fn wildcard_requirements() {
        for requirement in ["*", "x", "X"] {
            assert!(matches(requirement, "0.0.1"));
            assert!(matches(requirement, "9.9.9"));
            assert!(!matches(requirement, "1.2.3-alpha"));
        }

        for requirement in ["1.*", "1.x"] {
            assert!(matches(requirement, "1.0.0"));
            assert!(matches(requirement, "1.9.9"));
            assert!(!matches(requirement, "2.0.0"));
            assert!(!matches(requirement, "0.9.9"));
        }

        for requirement in ["1.2.*", "1.2.x"] {
            assert!(matches(requirement, "1.2.0"));
            assert!(matches(requirement, "1.2.9"));
            assert!(!matches(requirement, "1.3.0"));
            assert!(!matches(requirement, "1.1.9"));
        }
    }

    // -- Comparators -------------------------------------------------------

    #[test]
    fn comparator_requirements() {
        assert!(matches(">1.2.3", "1.2.4"));
        assert!(!matches(">1.2.3", "1.2.3"));

        assert!(matches(">=1.2.3", "1.2.3"));
        assert!(matches(">=1.2.3", "1.9.9"));
        assert!(!matches(">=1.2.3", "1.2.2"));

        assert!(matches("<2.0.0", "1.9.9"));
        assert!(!matches("<2.0.0", "2.0.0"));

        assert!(matches("<=2.0.0", "2.0.0"));
        assert!(!matches("<=2.0.0", "2.0.1"));
    }

    #[test]
    fn partial_comparators() {
        assert!(matches(">=1.2", "1.2.0"));
        assert!(matches(">=1.2", "1.9.9"));
        assert!(!matches(">=1.2", "1.1.9"));

        assert!(matches(">1.2", "1.3.0"));
        assert!(!matches(">1.2", "1.2.9"));

        assert!(matches("<2", "1.9.9"));
        assert!(!matches("<2", "2.0.0"));

        assert!(matches("<=2", "2.9.9"));
        assert!(!matches("<=2", "3.0.0"));

        assert!(matches("<=1.2", "1.2.9"));
        assert!(!matches("<=1.2", "1.3.0"));

        assert!(matches(">=1", "1.0.0"));
        assert!(!matches(">=1", "0.9.9"));
    }

    #[test]
    fn operator_accepts_optional_whitespace() {
        assert!(matches(">= 1.2.0", "1.5.0"));
        assert!(matches("< 2.0.0", "1.5.0"));
        assert!(matches("^ 1.2", "1.5.0"));
    }

    // -- AND ranges --------------------------------------------------------

    #[test]
    fn and_ranges() {
        assert!(matches(">=1.2.0, <1.5.0", "1.2.0"));
        assert!(matches(">=1.2.0, <1.5.0", "1.4.9"));
        assert!(!matches(">=1.2.0, <1.5.0", "1.5.0"));
        assert!(!matches(">=1.2.0, <1.5.0", "1.1.9"));

        assert!(matches(">=1, <2", "1.9.9"));
        assert!(!matches(">=1, <2", "2.0.0"));

        assert!(matches(">=1.0.0, <=1.0.5", "1.0.5"));
        assert!(!matches(">=1.0.0, <=1.0.5", "1.0.6"));
    }

    #[test]
    fn whitespace_around_commas_is_tolerated() {
        assert!(matches("  >=1.0.0 ,  <2.0.0  ", "1.5.0"));
    }

    // -- Prerelease opt-in -------------------------------------------------

    #[test]
    fn stable_requirements_do_not_match_prereleases() {
        assert!(!matches("^1.2.3", "1.2.3-alpha"));
        assert!(!matches("^1.2.3", "1.2.4-beta"));
        assert!(!matches(">=1.0.0", "1.5.0-alpha"));
        assert!(!matches("*", "1.0.0-alpha"));
        assert!(!matches("=1.2.3", "1.2.3-alpha"));
    }

    #[test]
    fn prerelease_comparator_opt_in_requires_same_core_tuple() {
        assert!(matches("^1.2.3-alpha", "1.2.3-beta"));
        assert!(matches("^1.2.3-alpha", "1.2.3"));
        assert!(!matches("^1.2.3-alpha", "1.3.0-beta"));
        assert!(matches("^1.2.3-alpha", "1.3.0"));

        assert!(matches(">=1.2.3-alpha, <2.0.0", "1.2.3-beta"));
        assert!(!matches(">=1.2.3-alpha, <2.0.0", "1.3.0-beta"));
        assert!(matches(">=1.2.3-alpha, <2.0.0", "1.3.0"));

        assert!(matches("=1.2.3-alpha", "1.2.3-alpha"));
        assert!(!matches("=1.2.3-alpha", "1.2.3-beta"));

        assert!(matches(">1.2.3-alpha", "1.2.3-beta"));
        assert!(!matches(">1.2.3-alpha", "1.2.4-alpha"));
    }

    // -- Build metadata in requirements ------------------------------------

    #[test]
    fn requirement_build_metadata_is_ignored() {
        assert!(matches("1.2.3+build.9", "1.2.3"));
        assert!(matches("1.2.3+build.9", "1.2.3+other"));
        assert!(matches("^1.2.3+abc", "1.9.0"));
        assert!(matches("=1.2.3+abc", "1.2.3+xyz"));
    }

    // -- Display / FromStr -------------------------------------------------

    #[test]
    fn requirement_display_and_from_str() {
        let requirement: VersionReq = ">=1.2, <2".parse().unwrap();
        assert_eq!(requirement.to_string(), ">=1.2, <2");

        let requirement = req("  ^1.2.3  ");
        assert_eq!(requirement.to_string(), "^1.2.3");
    }

    // -- Invalid requirements ---------------------------------------------

    #[test]
    fn rejects_invalid_requirements() {
        for s in [
            "",
            "   ",
            ",",
            "1.2.3,",
            ",1.2.3",
            ">=1.2.0, , <2.0.0",
            "^",
            "~",
            ">=",
            "<",
            "=",
            "abc",
            "1.2.3.4",
            "01.2.3",
            "1..2",
            "1.2.3.4.5",
            "1.*.2",
            "*.1",
            "1.x.x",
            "^1.*",
            "~1.x",
            ">=1.*",
            "1.2.3-",
            "1.2.3+",
            "1.2-alpha",
            "1.2.3-alpha_beta",
            ">=1.2.3 <2.0.0",
            "==1.2.3",
            ">>1.2.3",
            "1.2.3-beta..1",
            "v1.2.3",
            ">=1.2.3, ",
            "1.2.3+build_meta",
        ] {
            assert!(
                VersionReq::parse(s).is_err(),
                "expected requirement '{}' to be rejected",
                s
            );
        }
    }
}
