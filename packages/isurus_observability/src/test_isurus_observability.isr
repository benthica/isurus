mod test_isurus_observability
import lib

pub fn test_traceparent_and_latency() -> bool {
    let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    if !is_valid_traceparent(valid_tp) { return false }
    if is_valid_traceparent("invalid") { return false }
    return str_len(latency_bucket(25)) > 0
}
