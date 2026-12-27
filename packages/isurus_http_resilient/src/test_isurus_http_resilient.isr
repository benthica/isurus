mod test_isurus_http_resilient
import lib

pub fn test_retry_and_circuit() -> bool {
    if !is_retryable_status(503) { return false }
    if is_retryable_status(400) { return false }
    if compute_backoff_ms(1, 100, 1000) < 100 { return false }
    let cb = circuit_new(3, 5000)
    return circuit_allow_request(cb, 1000)
}
