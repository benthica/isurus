mod test_redis_resp3

import redis_resp3

pub fn test_frame_classification() -> bool {
    return str_eq(resp3_classify("_\r\n"), "null")
        && str_eq(resp3_classify("#t\r\n"), "boolean")
        && str_eq(resp3_classify("#f\r\n"), "boolean")
        && str_eq(resp3_classify(",3.14\r\n"), "double")
        && str_eq(resp3_classify("(123456789012345678901234567890\r\n"), "bignumber")
        && str_eq(resp3_classify(">3\r\n"), "push")
        && str_eq(resp3_classify("%2\r\n"), "map")
        && str_eq(resp3_classify("~3\r\n"), "set")
        && str_eq(resp3_classify("=15\r\ntxt:Some string\r\n"), "verbatim")
        && str_eq(resp3_classify("+OK\r\n"), "simple_string")
        && str_eq(resp3_classify("-ERR bad\r\n"), "simple_error")
        && str_eq(resp3_classify(":42\r\n"), "integer")
        && str_eq(resp3_classify("$3\r\nfoo\r\n"), "bulk_string")
        && str_eq(resp3_classify("*2\r\n"), "array")
        && str_eq(resp3_classify("!4\r\ntest\r\n"), "bulk_error")
        && str_eq(resp3_classify(""), "unknown")
        && str_eq(resp3_classify("?foo"), "unknown")
        && resp3_is_aggregate("*2\r\n")
        && resp3_is_aggregate("%1\r\n")
        && resp3_is_aggregate("~1\r\n")
        && resp3_is_aggregate(">3\r\n")
        && !resp3_is_aggregate(",1.5\r\n")
        && !resp3_is_aggregate("_\r\n")
}

pub fn test_scalars_null_bool_double_bignumber() -> bool {
    let null_enc = resp3_encode_null()
    let null_ok = str_eq(null_enc, "_\r\n")
        && resp3_decode_null(null_enc)
        && !resp3_decode_null("#t\r\n")

    let t_enc = resp3_encode_bool(true)
    let f_enc = resp3_encode_bool(false)
    let t_ok = match resp3_decode_bool(t_enc) {
        Some(v) => v,
        None => false,
    }
    let f_ok = match resp3_decode_bool(f_enc) {
        Some(v) => !v,
        None => false,
    }
    let bad_bool_ok = match resp3_decode_bool("#x\r\n") {
        Some(_) => false,
        None => true,
    }

    let d1_enc = match resp3_encode_double("-1.23e+4") {
        Some(s) => s,
        None => "",
    }
    let d1_dec = match resp3_decode_double(d1_enc) {
        Some(s) => str_eq(s, "-1.23e+4"),
        None => false,
    }
    let inf_ok = match resp3_encode_double("inf") {
        Some(s) => str_eq(s, ",inf\r\n"),
        None => false,
    }
    let nan_ok = match resp3_decode_double(",nan\r\n") {
        Some(s) => str_eq(s, "nan"),
        None => false,
    }
    let bad_d1 = match resp3_encode_double("1.0\r\n+OK") {
        Some(_) => false,
        None => true,
    }
    let bad_d2 = match resp3_encode_double("abc") {
        Some(_) => false,
        None => true,
    }

    let big = "3492890328409238509324850943850943825024385"
    let big_enc = match resp3_encode_bignumber(big) {
        Some(s) => s,
        None => "",
    }
    let big_dec = match resp3_decode_bignumber(big_enc) {
        Some(s) => str_eq(s, big),
        None => false,
    }
    let neg_big_ok = match resp3_encode_bignumber("-999999999999999999999") {
        Some(s) => str_eq(s, "(-999999999999999999999\r\n"),
        None => false,
    }
    let bad_big = match resp3_encode_bignumber("12a34") {
        Some(_) => false,
        None => true,
    }
    let bad_big_crlf = match resp3_encode_bignumber("12\r\n") {
        Some(_) => false,
        None => true,
    }

    return null_ok && t_ok && f_ok && bad_bool_ok
        && d1_dec && inf_ok && nan_ok && bad_d1 && bad_d2
        && big_dec && neg_big_ok && bad_big && bad_big_crlf
}

pub fn test_verbatim_and_bulk_strings() -> bool {
    let verb_enc = match resp3_encode_verbatim("txt", "Some string") {
        Some(s) => s,
        None => "",
    }
    if !str_eq(verb_enc, "=15\r\ntxt:Some string\r\n") {
        return false
    }
    let verb_dec = match resp3_decode_verbatim(verb_enc) {
        Some(v) => str_eq(v.encoding, "txt") && str_eq(v.data, "Some string"),
        None => false,
    }
    let bad_enc_len = match resp3_encode_verbatim("text", "hi") {
        Some(_) => false,
        None => true,
    }
    let bad_enc_colon = match resp3_encode_verbatim("a:b", "hi") {
        Some(_) => false,
        None => true,
    }
    let bad_verb_len = match resp3_decode_verbatim("=10\r\ntxt:short\r\n") {
        Some(_) => false,
        None => true,
    }

    let bulk = resp3_encode_bulk_string("hello\r\nworld")
    let bulk_ok = match resp3_decode_bulk_string(bulk) {
        Some(s) => str_eq(s, "hello\r\nworld"),
        None => false,
    }
    let bad_bulk = match resp3_decode_bulk_string("$5\r\nhi\r\n") {
        Some(_) => false,
        None => true,
    }

    return verb_dec && bad_enc_len && bad_enc_colon && bad_verb_len && bulk_ok && bad_bulk
}

pub fn test_map_set_push_and_hello3() -> bool {
    let m_enc = match resp3_encode_map(["a", "b"], [resp3_encode_bool(true), resp3_encode_null()]) {
        Some(s) => s,
        None => "",
    }
    let m_expected = "%2\r\n$1\r\na\r\n#t\r\n$1\r\nb\r\n_\r\n"
    let m_ok = str_eq(m_enc, m_expected)
    let m_len_ok = match resp3_decode_map_len(m_enc) {
        Some(n) => n == 2,
        None => false,
    }
    let m_mismatch_ok = match resp3_encode_map(["a", "b"], [resp3_encode_null()]) {
        Some(_) => false,
        None => true,
    }

    let s_enc = resp3_encode_set([resp3_encode_bulk_string("x"), resp3_encode_bulk_string("y")])
    let s_ok = str_eq(s_enc, "~2\r\n$1\r\nx\r\n$1\r\ny\r\n")
    let s_len_ok = match resp3_decode_set_len(s_enc) {
        Some(n) => n == 2,
        None => false,
    }

    let p_enc = resp3_encode_push([
        resp3_encode_bulk_string("message"),
        resp3_encode_bulk_string("news"),
        resp3_encode_bulk_string("hi"),
    ])
    let p_len_ok = match resp3_decode_push_len(p_enc) {
        Some(n) => n == 3,
        None => false,
    }

    let hello_ok = str_eq(resp3_encode_hello3(), "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n")
    return m_ok && m_len_ok && m_mismatch_ok && s_ok && s_len_ok && p_len_ok && hello_ok
}

pub fn test_pubsub_commands_and_crlf_defense() -> bool {
    let sub_ok = match resp3_cmd_subscribe(["news", "alerts"]) {
        Some(cmd) => str_eq(cmd, "*3\r\n$9\r\nSUBSCRIBE\r\n$4\r\nnews\r\n$6\r\nalerts\r\n"),
        None => false,
    }
    let sub_empty_rejected = match resp3_cmd_subscribe([]) {
        Some(_) => false,
        None => true,
    }
    let sub_crlf_rejected = match resp3_cmd_subscribe(["news\r\nFLUSHALL"]) {
        Some(_) => false,
        None => true,
    }
    let sub_lf_rejected = match resp3_cmd_subscribe(["news\nquit"]) {
        Some(_) => false,
        None => true,
    }

    let unsub_all_ok = match resp3_cmd_unsubscribe([]) {
        Some(cmd) => str_eq(cmd, "*1\r\n$11\r\nUNSUBSCRIBE\r\n"),
        None => false,
    }
    let psub_ok = match resp3_cmd_psubscribe(["events.*"]) {
        Some(cmd) => str_eq(cmd, "*2\r\n$10\r\nPSUBSCRIBE\r\n$8\r\nevents.*\r\n"),
        None => false,
    }
    let psub_crlf_rejected = match resp3_cmd_psubscribe(["ev*\r\nAUTH x"]) {
        Some(_) => false,
        None => true,
    }
    let pub_ok = match resp3_cmd_publish("chat", "line1\r\nline2") {
        Some(cmd) => str_eq(cmd, "*3\r\n$7\r\nPUBLISH\r\n$4\r\nchat\r\n$12\r\nline1\r\nline2\r\n"),
        None => false,
    }
    let pub_crlf_chan_rejected = match resp3_cmd_publish("chat\r\n", "hi") {
        Some(_) => false,
        None => true,
    }

    return sub_ok && sub_empty_rejected && sub_crlf_rejected && sub_lf_rejected
        && unsub_all_ok && psub_ok && psub_crlf_rejected && pub_ok && pub_crlf_chan_rejected
}

pub fn test_pubsub_state_machine() -> bool {
    let s0 = pubsub_new()
    if pubsub_is_active(s0) || pubsub_subscription_count(s0) != 0 {
        return false
    }
    // Subscribe valid channel
    let s1 = pubsub_on_subscribe(s0, "news")
    if !pubsub_is_active(s1) || pubsub_subscription_count(s1) != 1 || !pubsub_has_channel(s1, "news") {
        return false
    }
    // Duplicate subscribe is idempotent
    let s2 = pubsub_on_subscribe(s1, "news")
    if pubsub_subscription_count(s2) != 1 {
        return false
    }
    // CRLF channel rejected by state machine
    let s2_bad = pubsub_on_subscribe(s2, "evil\r\n")
    if pubsub_subscription_count(s2_bad) != 1 || pubsub_has_channel(s2_bad, "evil\r\n") {
        return false
    }
    // Pattern subscribe
    let s3 = pubsub_on_psubscribe(s2, "logs.*")
    if !pubsub_is_active(s3) || pubsub_subscription_count(s3) != 2 || !pubsub_has_pattern(s3, "logs.*") {
        return false
    }
    // Unsubscribe channel, pattern remains active
    let s4 = pubsub_on_unsubscribe(s3, "news")
    if !pubsub_is_active(s4) || pubsub_subscription_count(s4) != 1 || pubsub_has_channel(s4, "news") {
        return false
    }
    // Punsubscribe last pattern, transitions back to inactive
    let s5 = pubsub_on_punsubscribe(s4, "logs.*")
    return !pubsub_is_active(s5) && pubsub_subscription_count(s5) == 0 && !pubsub_has_pattern(s5, "logs.*")
}
