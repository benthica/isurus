mod test_isurus_async_structured
import lib

pub fn test_retry_policy() -> bool {
    let pol = retry_policy_default()
    if !should_retry(pol, 0, true) { return false }
    if should_retry(pol, 0, false) { return false }
    return backoff_delay_ms(pol, 1) >= 0
}
