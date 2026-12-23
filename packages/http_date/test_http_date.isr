mod test_http_date

import lib

pub fn test_parse_and_format_rfc9110_example() -> bool {
    let raw = "Sun, 06 Nov 1994 08:49:37 GMT"
    let parsed = parse_http_date(raw)
    let formatted = format_http_date(parsed.date)
    let epoch = parse_epoch_seconds(raw)
    let back = format_epoch_seconds(epoch.seconds)
    return parsed.ok
        && parsed.date.year == 1994
        && parsed.date.month == 11
        && parsed.date.day == 6
        && parsed.date.hour == 8
        && parsed.date.minute == 49
        && parsed.date.second == 37
        && parsed.date.weekday == 0
        && formatted.ok
        && str_eq(formatted.value, raw)
        && epoch.ok
        && epoch.seconds == 784111777
        && back.ok
        && str_eq(back.value, raw)
}

pub fn test_epoch_origin_and_pre_1970() -> bool {
    let origin_raw = "Thu, 01 Jan 1970 00:00:00 GMT"
    let pre_raw = "Wed, 31 Dec 1969 23:59:59 GMT"
    let origin_ep = parse_epoch_seconds(origin_raw)
    let pre_ep = parse_epoch_seconds(pre_raw)
    let origin_fmt = format_epoch_seconds(0)
    let pre_fmt = format_epoch_seconds(-1)
    return origin_ep.ok && origin_ep.seconds == 0
        && pre_ep.ok && pre_ep.seconds == -1
        && origin_fmt.ok && str_eq(origin_fmt.value, origin_raw)
        && pre_fmt.ok && str_eq(pre_fmt.value, pre_raw)
}

pub fn test_leap_year_and_month_day_bounds() -> bool {
    let leap_2000 = parse_http_date("Tue, 29 Feb 2000 12:00:00 GMT")
    let leap_2024 = parse_http_date("Thu, 29 Feb 2024 00:00:00 GMT")
    let non_leap_1900 = parse_http_date("Thu, 29 Feb 1900 00:00:00 GMT")
    let non_leap_2023 = parse_http_date("Wed, 29 Feb 2023 00:00:00 GMT")
    let apr_31 = parse_http_date("Tue, 31 Apr 2024 00:00:00 GMT")
    let day_00 = parse_http_date("Mon, 00 Jan 2024 00:00:00 GMT")
    return is_leap_year(2000)
        && is_leap_year(2024)
        && !is_leap_year(1900)
        && !is_leap_year(2023)
        && leap_2000.ok && leap_2000.date.day == 29
        && leap_2024.ok && leap_2024.date.day == 29
        && !non_leap_1900.ok && str_eq(non_leap_1900.err, "invalid_day")
        && !non_leap_2023.ok && str_eq(non_leap_2023.err, "invalid_day")
        && !apr_31.ok && str_eq(apr_31.err, "invalid_day")
        && !day_00.ok && str_eq(day_00.err, "invalid_day")
}

pub fn test_weekday_verification() -> bool {
    // 1994-11-06 is Sunday, not Monday.
    let bad_wd = parse_http_date("Mon, 06 Nov 1994 08:49:37 GMT")
    let bad_fmt = format_http_date(HttpDate {
        year: 1994,
        month: 11,
        day: 6,
        hour: 8,
        minute: 49,
        second: 37,
        weekday: 1,
    })
    return !bad_wd.ok
        && str_eq(bad_wd.err, "weekday_mismatch")
        && !bad_fmt.ok
        && str_eq(bad_fmt.err, "invalid_date")
}

pub fn test_rejects_crlf_and_malformed() -> bool {
    let crlf = parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT\r\n")
    let lf = parse_http_date("Sun, 06 Nov 1994\n08:49:37 GMT")
    let too_short = parse_http_date("Sun, 06 Nov 1994 08:49:37")
    let utc = parse_http_date("Sun, 06 Nov 1994 08:49:37 UTC")
    let lower_gmt = parse_http_date("Sun, 06 Nov 1994 08:49:37 gmt")
    let lower_mon = parse_http_date("Sun, 06 nov 1994 08:49:37 GMT")
    let bad_wd_name = parse_http_date("Xyz, 06 Nov 1994 08:49:37 GMT")
    let bad_hour = parse_http_date("Sun, 06 Nov 1994 24:00:00 GMT")
    let bad_min = parse_http_date("Sun, 06 Nov 1994 08:60:00 GMT")
    let bad_sec = parse_http_date("Sun, 06 Nov 1994 08:49:60 GMT")
    return !crlf.ok && str_eq(crlf.err, "crlf_injection")
        && !lf.ok && str_eq(lf.err, "crlf_injection")
        && !too_short.ok && str_eq(too_short.err, "invalid_length")
        && !utc.ok && str_eq(utc.err, "invalid_format")
        && !lower_gmt.ok && str_eq(lower_gmt.err, "invalid_format")
        && !lower_mon.ok && str_eq(lower_mon.err, "invalid_month")
        && !bad_wd_name.ok && str_eq(bad_wd_name.err, "invalid_weekday")
        && !bad_hour.ok && str_eq(bad_hour.err, "invalid_time")
        && !bad_min.ok && str_eq(bad_min.err, "invalid_time")
        && !bad_sec.ok && str_eq(bad_sec.err, "invalid_time")
}

pub fn test_headers_and_format_line() -> bool {
    let parsed = parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT")
    let d_hdr = date_header(parsed.date)
    let lm_hdr = last_modified_header(parsed.date)
    let bad_hdr = date_header(HttpDate {
        year: 2023,
        month: 2,
        day: 29,
        hour: 0,
        minute: 0,
        second: 0,
        weekday: 3,
    })
    let mut ok_d = false
    match d_hdr {
        Some(h) => {
            ok_d = str_eq(h.name, "Date")
                && str_eq(format_header_line(h), "Date: Sun, 06 Nov 1994 08:49:37 GMT")
        },
        None => { ok_d = false },
    }
    let mut ok_lm = false
    match lm_hdr {
        Some(h) => {
            ok_lm = str_eq(h.name, "Last-Modified")
                && str_eq(format_header_line(h), "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT")
        },
        None => { ok_lm = false },
    }
    let mut ok_none = false
    match bad_hdr {
        Some(_) => { ok_none = false },
        None => { ok_none = true },
    }
    return ok_d && ok_lm && ok_none
}

pub fn test_if_modified_since() -> bool {
    let t1 = "Sun, 06 Nov 1994 08:49:37 GMT"
    let t2 = "Sun, 06 Nov 1994 08:49:38 GMT"
    let absent = eval_if_modified_since("", t1)
    let same = eval_if_modified_since(t1, t1)
    let older = eval_if_modified_since(t2, t1)
    let newer = eval_if_modified_since(t1, t2)
    let bad_hdr = eval_if_modified_since("Sun, 06 Nov 1994 08:49:37 GMT\r\n", t1)
    let bad_lm = eval_if_modified_since(t1, "not-a-date")
    return absent.ok && absent.status == 200 && !absent.matched
        && same.ok && same.status == 304 && same.matched
        && older.ok && older.status == 304 && older.matched
        && newer.ok && newer.status == 200 && !newer.matched
        && !bad_hdr.ok && bad_hdr.status == 400
        && !bad_lm.ok && bad_lm.status == 400
}

pub fn test_if_unmodified_since() -> bool {
    let t1 = "Sun, 06 Nov 1994 08:49:37 GMT"
    let t2 = "Sun, 06 Nov 1994 08:49:38 GMT"
    let absent = eval_if_unmodified_since("", t1)
    let same = eval_if_unmodified_since(t1, t1)
    let older = eval_if_unmodified_since(t2, t1)
    let newer = eval_if_unmodified_since(t1, t2)
    let bad_hdr = eval_if_unmodified_since("Sun, 06 Nov 1994 08:49:37 GMT\n", t1)
    let bad_lm = eval_if_unmodified_since(t1, "Mon, 06 Nov 1994 08:49:37 GMT")
    return absent.ok && absent.status == 200 && !absent.matched
        && same.ok && same.status == 200 && same.matched
        && older.ok && older.status == 200 && older.matched
        && newer.ok && newer.status == 412 && !newer.matched
        && !bad_hdr.ok && bad_hdr.status == 400
        && !bad_lm.ok && bad_lm.status == 400
}
