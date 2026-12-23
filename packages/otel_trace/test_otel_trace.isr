mod test_otel_trace

import lib

pub fn test_parse_valid_traceparent() -> bool {
    let hdr = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    let r = parse_traceparent(hdr)
    return r.ok
        && str_eq(r.err, "")
        && str_eq(r.ctx.version, "00")
        && str_eq(r.ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736")
        && str_eq(r.ctx.span_id, "00f067aa0ba902b7")
        && str_eq(r.ctx.trace_flags, "01")
        && str_eq(r.header, hdr)
        && is_sampled(r.ctx)
}

pub fn test_parse_unsampled_and_future_flag_bits() -> bool {
    let r0 = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
    let r2 = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-02")
    let r3 = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03")
    return r0.ok && !is_sampled(r0.ctx)
        && r2.ok && !is_sampled(r2.ctx)
        && r3.ok && is_sampled(r3.ctx)
}

pub fn test_reject_all_zero_trace_and_span_ids() -> bool {
    let r_zero_trace = parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
    let r_zero_span = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
    return !r_zero_trace.ok
        && str_eq(r_zero_trace.err, "zero_trace_id")
        && !r_zero_span.ok
        && str_eq(r_zero_span.err, "zero_span_id")
}

pub fn test_reject_invalid_version_flags_and_uppercase() -> bool {
    let r_ff = parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    let r_v01 = parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    let r_v_bad = parse_traceparent("0g-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    let r_upper_trace = parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01")
    let r_upper_span = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01")
    let r_upper_flags = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A")
    let r_bad_flags = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz")
    return !r_ff.ok && str_eq(r_ff.err, "unsupported_version")
        && !r_v01.ok && str_eq(r_v01.err, "unsupported_version")
        && !r_v_bad.ok && str_eq(r_v_bad.err, "invalid_version")
        && !r_upper_trace.ok && str_eq(r_upper_trace.err, "invalid_trace_id")
        && !r_upper_span.ok && str_eq(r_upper_span.err, "invalid_span_id")
        && !r_upper_flags.ok && str_eq(r_upper_flags.err, "invalid_flags")
        && !r_bad_flags.ok && str_eq(r_bad_flags.err, "invalid_flags")
}

pub fn test_reject_bad_length_delimiter_and_crlf() -> bool {
    let r_short = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0")
    let r_long = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010")
    let r_delim = parse_traceparent("00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    let r_crlf = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n")
    return !r_short.ok && str_eq(r_short.err, "invalid_length")
        && !r_long.ok && str_eq(r_long.err, "invalid_length")
        && !r_delim.ok && str_eq(r_delim.err, "invalid_delimiter")
        && !r_crlf.ok && str_eq(r_crlf.err, "crlf_in_header")
}

pub fn test_format_and_with_sampled() -> bool {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736"
    let sid = "00f067aa0ba902b7"
    let hdr = format_traceparent_parts(tid, sid, "01")
    if !str_eq(hdr, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") {
        return false
    }
    let bad = format_traceparent_parts("00000000000000000000000000000000", sid, "01")
    let parsed = parse_traceparent(hdr)
    let unsampled = with_sampled(parsed.ctx, false)
    let resampled = with_sampled(unsampled, true)
    let preserve_hi = with_sampled(TraceContext {
        version: "00",
        trace_id: tid,
        span_id: sid,
        trace_flags: "02",
    }, true)
    return str_eq(bad, "")
        && str_eq(unsampled.trace_flags, "00")
        && str_eq(resampled.trace_flags, "01")
        && str_eq(preserve_hi.trace_flags, "03")
}

pub fn test_child_span_header_and_derivation() -> bool {
    let parent_hdr = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    let child_sid = "b7ad6b7169203331"
    let child_hdr = next_child_traceparent(parent_hdr, child_sid)
    let bad_child = next_child_traceparent(parent_hdr, "0000000000000000")
    let bad_parent = next_child_traceparent("invalid", child_sid)
    let derived1 = derive_child_span_id("00f067aa0ba902b7", 1)
    let derived2 = derive_child_span_id("00f067aa0ba902b7", 2)
    return str_eq(child_hdr, "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01")
        && str_eq(bad_child, "")
        && str_eq(bad_parent, "")
        && is_valid_span_id(derived1)
        && is_valid_span_id(derived2)
        && !str_eq(derived1, derived2)
        && str_eq(derive_child_span_id("0000000000000000", 1), "")
}

pub fn test_tracestate_entry_validation() -> bool {
    let ok1 = parse_tracestate_entry("rojo=00f067aa0ba902b7")
    let ok2 = parse_tracestate_entry("congo=t61rcWkgMzE")
    let ok3 = parse_tracestate_entry("1a@vendor_1=abc-123")
    let bad_upper_key = parse_tracestate_entry("Rojo=1")
    let bad_crlf = parse_tracestate_entry("rojo=1\r\ninjected=2")
    let bad_no_eq = parse_tracestate_entry("rojo")
    let bad_trail_sp = parse_tracestate_entry("rojo=abc ")
    let bad_comma_val = parse_tracestate_entry("rojo=a,b")
    let bad_eq_val = parse_tracestate_entry("rojo=a=b")
    let formatted = format_tracestate_entry("rojo", "00f067aa0ba902b7")
    let formatted_bad = format_tracestate_entry("BadKey", "v")
    return ok1.ok && str_eq(ok1.key, "rojo") && str_eq(ok1.value, "00f067aa0ba902b7")
        && ok2.ok
        && ok3.ok && str_eq(ok3.key, "1a@vendor_1")
        && !bad_upper_key.ok && str_eq(bad_upper_key.err, "invalid_key")
        && !bad_crlf.ok && str_eq(bad_crlf.err, "crlf_in_entry")
        && !bad_no_eq.ok && str_eq(bad_no_eq.err, "missing_equals")
        && !bad_trail_sp.ok && str_eq(bad_trail_sp.err, "invalid_value")
        && !bad_comma_val.ok && str_eq(bad_comma_val.err, "invalid_value")
        && !bad_eq_val.ok && str_eq(bad_eq_val.err, "invalid_value")
        && str_eq(formatted, "rojo=00f067aa0ba902b7")
        && str_eq(formatted_bad, "")
}

pub fn test_tracestate_header_validation_and_limits() -> bool {
    let valid_hdr = "rojo=00f067aa0ba902b7, congo=t61rcWkgMzE"
    let dup_hdr = "rojo=1, congo=2, rojo=3"
    let crlf_hdr = "rojo=1\ncongo=2"
    let empty_ok = validate_tracestate("")
    // 257-char value exceeds W3C 256-char limit.
    let mut long_val = ""
    let mut i = 0
    while i < 257 {
        long_val = str_concat(long_val, "a")
        i = i + 1
    }
    let long_key_invalid = !is_valid_tracestate_key(long_val)
    let long_val_invalid = !is_valid_tracestate_value(long_val)
    return validate_tracestate(valid_hdr)
        && !validate_tracestate(dup_hdr)
        && !validate_tracestate(crlf_hdr)
        && empty_ok
        && long_key_invalid
        && long_val_invalid
}
