mod test_email_header_guard

import lib

pub fn test_crlf_and_control_rejection_headers_and_subjects() -> bool uses [] {
    let h_cr = validate_header_value("Subject", "Hello\rBcc: evil@example.com")
    let h_lf = validate_header_value("Subject", "Hello\nBcc: evil@example.com")
    let h_tab = validate_header_value("X-Mailer", "Isurus\t1.0")
    let n_crlf = validate_header_name("Sub\r\nject")
    let n_tab = validate_header_name("X\tMailer")
    let s_crlf = validate_subject("Order\r\nConfirmed")
    let s_ok = validate_subject("Order #12345 Confirmed")

    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("clean")
        && has_control_chars("a\tb")
        && !has_control_chars("Hello World 123!")
        && !h_cr.ok && str_eq(h_cr.reason, "crlf_rejected")
        && !h_lf.ok && str_eq(h_lf.reason, "crlf_rejected")
        && !h_tab.ok && str_eq(h_tab.reason, "control_char")
        && !n_crlf.ok && str_eq(n_crlf.reason, "crlf_rejected")
        && !n_tab.ok && str_eq(n_tab.reason, "control_char")
        && !s_crlf.ok && str_eq(s_crlf.reason, "crlf_rejected")
        && s_ok.ok && str_eq(s_ok.reason, "ok")
}

pub fn test_header_name_token_and_allowlist() -> bool uses [] {
    let ok_from = validate_header_name("From")
    let ok_reply = validate_header_name("REPLY-TO")
    let ok_corr = validate_header_name("X-Correlation-Id")
    let bad_empty = validate_header_name("")
    let bad_colon = validate_header_name("From:")
    let bad_space = validate_header_name("X Mailer")
    let bad_hyphen = validate_header_name("-X-Test")
    let bad_unlisted = validate_header_name("X-Evil-Header")
    let bad_line = format_header_line("X-Evil-Header", "val")
    let ok_line = format_header_line("Reply-To", "support@example.org")

    return is_valid_header_token("X-Custom-1")
        && !is_valid_header_token("X-Custom-")
        && !is_valid_header_token("X_Custom")
        && ok_from.ok && str_eq(ok_from.name, "from")
        && ok_reply.ok && str_eq(ok_reply.name, "reply-to")
        && ok_corr.ok && str_eq(ok_corr.name, "x-correlation-id")
        && !bad_empty.ok && str_eq(bad_empty.reason, "empty_header_name")
        && !bad_colon.ok && str_eq(bad_colon.reason, "invalid_header_token")
        && !bad_space.ok && str_eq(bad_space.reason, "invalid_header_token")
        && !bad_hyphen.ok && str_eq(bad_hyphen.reason, "invalid_header_token")
        && !bad_unlisted.ok && str_eq(bad_unlisted.reason, "header_not_allowed")
        && str_eq(bad_line, "")
        && str_eq(ok_line, "Reply-To: support@example.org")
}

pub fn test_header_value_and_subject_length_bounds() -> bool uses [] {
    let empty_val = validate_header_value("Subject", "   ")
    let empty_subj = validate_subject("   ")
    let mut s = "a"
    let mut i = 0
    while i < 255 {
        s = str_concat(s, "a")
        i = i + 1
    }
    let subj_over = validate_subject(s)
    let mut name_long = "X-"
    let mut j = 0
    while j < 64 {
        name_long = str_concat(name_long, "a")
        j = j + 1
    }
    let name_over = validate_header_name(name_long)

    return !empty_val.ok && str_eq(empty_val.reason, "empty_header_value")
        && !empty_subj.ok && str_eq(empty_subj.reason, "empty_subject")
        && !subj_over.ok && str_eq(subj_over.reason, "subject_too_long")
        && !name_over.ok && str_eq(name_over.reason, "header_name_too_long")
}

pub fn test_single_email_address_valid_cases() -> bool uses [] {
    let r1 = validate_email_address("alice@example.com")
    let r2 = validate_email_address("first.last+tag_1%foo@sub.example.co.uk")
    let r3 = validate_email_address("User@EXAMPLE.ORG")

    return r1.ok
        && str_eq(r1.local, "alice")
        && str_eq(r1.domain, "example.com")
        && str_eq(r1.reason, "ok")
        && r2.ok
        && str_eq(r2.domain, "sub.example.co.uk")
        && r3.ok
        && str_eq(r3.local, "User")
        && str_eq(r3.domain, "example.org")
        && is_valid_email_address("ops-team@mail-01.service.io")
}

pub fn test_single_email_address_rejects_at_and_bounds() -> bool uses [] {
    let empty = validate_email_address("")
    let no_at = validate_email_address("alice.example.com")
    let two_at = validate_email_address("a@b@example.com")
    let no_local = validate_email_address("@example.com")
    let no_domain = validate_email_address("alice@")
    let crlf_addr = validate_email_address("alice@example.com\r\nBcc:x@y.com")

    let mut local_65 = ""
    let mut i = 0
    while i < 65 {
        local_65 = str_concat(local_65, "a")
        i = i + 1
    }
    let long_local = validate_email_address(str_concat(local_65, "@example.com"))

    let mut long_addr = local_65
    let mut j = 0
    while j < 4 {
        long_addr = str_concat(long_addr, "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghij")
        j = j + 1
    }
    let over_254 = validate_email_address(str_concat(long_addr, "@example.com"))

    return !empty.ok && str_eq(empty.reason, "empty_address")
        && !no_at.ok && str_eq(no_at.reason, "missing_at")
        && !two_at.ok && str_eq(two_at.reason, "multiple_at")
        && !no_local.ok && str_eq(no_local.reason, "empty_local")
        && !no_domain.ok && str_eq(no_domain.reason, "empty_domain")
        && !crlf_addr.ok && str_eq(crlf_addr.reason, "crlf_rejected")
        && !long_local.ok && str_eq(long_local.reason, "local_too_long")
        && !over_254.ok && str_eq(over_254.reason, "address_too_long")
}

pub fn test_single_email_address_rejects_domain_and_delimiters() -> bool uses [] {
    let no_dot = validate_email_address("alice@localhost")
    let lead_dot = validate_email_address("alice@.example.com")
    let trail_dot = validate_email_address("alice@example.com.")
    let dbl_dot = validate_email_address("alice@ex..ample.com")
    let bad_hyphen = validate_email_address("alice@-example.com")
    let bad_tld = validate_email_address("alice@example.c")
    let num_tld = validate_email_address("alice@example.123")
    let local_dot = validate_email_address(".alice@example.com")
    let local_dbl_dot = validate_email_address("a..b@example.com")
    let space = validate_email_address("alice @example.com")
    let quote = validate_email_address("\"alice\"@example.com")
    let angle = validate_email_address("<alice@example.com>")
    let comma = validate_email_address("a@example.com,b@example.com")

    return !no_dot.ok && str_eq(no_dot.reason, "domain_missing_dot")
        && !lead_dot.ok && str_eq(lead_dot.reason, "empty_domain_label")
        && !trail_dot.ok && str_eq(trail_dot.reason, "empty_domain_label")
        && !dbl_dot.ok && str_eq(dbl_dot.reason, "empty_domain_label")
        && !bad_hyphen.ok && str_eq(bad_hyphen.reason, "invalid_domain_hyphen")
        && !bad_tld.ok && str_eq(bad_tld.reason, "invalid_tld")
        && !num_tld.ok && str_eq(num_tld.reason, "invalid_tld")
        && !local_dot.ok && str_eq(local_dot.reason, "invalid_local_dot")
        && !local_dbl_dot.ok && str_eq(local_dbl_dot.reason, "invalid_local_dot")
        && !space.ok && str_eq(space.reason, "forbidden_char")
        && !quote.ok && str_eq(quote.reason, "forbidden_char")
        && !angle.ok && str_eq(angle.reason, "forbidden_char")
        && !comma.ok && str_eq(comma.reason, "forbidden_char")
}

pub fn test_sanitize_display_name_and_format_mailbox() -> bool uses [] {
    let cleaned = sanitize_display_name("  Alice\r\n\"Ops\"   <evil@x.com>,  Team;  ")
    let only_bad = sanitize_display_name("\r\n\"<>,;:\\")
    let mb_ok = format_mailbox("Alice\r\n <Team>", "alice@EXAMPLE.com")
    let mb_bare = format_mailbox("\"<>\"", "alice@example.com")
    let mb_bad = format_mailbox("Alice", "alice@example.com,evil@x.com")

    let mut long_name = ""
    let mut i = 0
    while i < 100 {
        long_name = str_concat(long_name, "A")
        i = i + 1
    }
    let truncated = sanitize_display_name(long_name)

    return str_eq(cleaned, "Alice Ops evil@x.com Team")
        && str_eq(only_bad, "")
        && str_eq(mb_ok, "Alice Team <alice@example.com>")
        && str_eq(mb_bare, "alice@example.com")
        && str_eq(mb_bad, "")
        && str_len(truncated) == max_display_name_len()
}
