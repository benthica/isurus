mod test_isurus_concurrency
import lib

pub fn test_deadline_budget() -> bool {
    let d1 = deadline_from_budget(1000, 500, "rpc")
    if !deadline_is_bounded(d1) { return false }
    let d2 = deadline_unbounded("bg")
    return !deadline_is_bounded(d2)
}
