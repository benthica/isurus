mod obs_log

fn json_str(value: str) -> str {
    let esc = json_escape(value)
    return str_concat(str_concat("\"", esc), "\"")
}

fn json_field_raw(key: str, raw_value: str) -> str {
    let k = json_str(key)
    return str_concat(str_concat(k, ":"), raw_value)
}

fn json_field_str(key: str, value: str) -> str {
    return json_field_raw(key, json_str(value))
}

fn json_field_i64(key: str, value: i64) -> str {
    return json_field_raw(key, i64_to_str(value))
}

fn join_fields(fields: vec[str]) -> str {
    let mut out = "{"
    let mut i = 0
    while i < fields.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, fields[i])
        i = i + 1
    }
    return str_concat(out, "}")
}

// Formats a single structured JSON log line with safely escaped string fields.
pub fn log_entry(ts_ms: i64, level: str, service: str, msg: str) -> str {
    let fields = [
        json_field_i64("ts_ms", ts_ms),
        json_field_str("level", level),
        json_field_str("service", service),
        json_field_str("msg", msg),
    ]
    return join_fields(fields)
}

pub fn log_info(ts_ms: i64, service: str, msg: str) -> str {
    return log_entry(ts_ms, "INFO", service, msg)
}

pub fn log_warn(ts_ms: i64, service: str, msg: str) -> str {
    return log_entry(ts_ms, "WARN", service, msg)
}

pub fn log_error(ts_ms: i64, service: str, msg: str) -> str {
    return log_entry(ts_ms, "ERROR", service, msg)
}

fn status_to_level(status: i64) -> str {
    if status >= 500 {
        return "ERROR"
    }
    if status >= 400 {
        return "WARN"
    }
    return "INFO"
}

// Formats a structured JSON log line for an HTTP request.
// Level is derived from status: >=500 ERROR, >=400 WARN, otherwise INFO.
pub fn log_http_request(
    ts_ms: i64,
    service: str,
    method: str,
    path: str,
    status: i64,
    latency_ms: i64,
) -> str {
    let level = status_to_level(status)
    let fields = [
        json_field_i64("ts_ms", ts_ms),
        json_field_str("level", level),
        json_field_str("service", service),
        json_field_str("method", method),
        json_field_str("path", path),
        json_field_i64("status", status),
        json_field_i64("latency_ms", latency_ms),
    ]
    return join_fields(fields)
}

fn prom_escape_help(value: str) -> str {
    let s1 = str_replace(value, "\\", "\\\\")
    return str_replace(s1, "\n", "\\n")
}

fn prom_escape_label_value(value: str) -> str {
    let s1 = str_replace(value, "\\", "\\\\")
    let s2 = str_replace(s1, "\n", "\\n")
    return str_replace(s2, "\"", "\\\"")
}

// Formats a single Prometheus label pair: key="escaped_value".
pub fn prom_label(key: str, value: str) -> str {
    let esc = prom_escape_label_value(value)
    return str_concat(str_concat(key, "=\""), str_concat(esc, "\""))
}

// Emits Prometheus # HELP and # TYPE header lines for a metric.
pub fn prom_help_type(name: str, help_text: str, metric_type: str) -> str {
    let help_esc = prom_escape_help(help_text)
    let help_line = str_concat(str_concat("# HELP ", name), str_concat(" ", help_esc))
    let type_line = str_concat(str_concat("# TYPE ", name), str_concat(" ", metric_type))
    return str_concat(str_concat(help_line, "\n"), type_line)
}

fn prom_sample_line(name: str, labels: str, value: i64) -> str {
    let v = i64_to_str(value)
    if str_len(labels) == 0 {
        return str_concat(str_concat(name, " "), v)
    }
    let labeled = str_concat(str_concat(name, "{"), str_concat(labels, "}"))
    return str_concat(str_concat(labeled, " "), v)
}

// Emits a Prometheus counter sample line: name{labels} value (or name value if labels is empty).
pub fn prom_counter_line(name: str, labels: str, value: i64) -> str {
    return prom_sample_line(name, labels, value)
}

// Emits a Prometheus gauge sample line: name{labels} value (or name value if labels is empty).
pub fn prom_gauge_line(name: str, labels: str, value: i64) -> str {
    return prom_sample_line(name, labels, value)
}
