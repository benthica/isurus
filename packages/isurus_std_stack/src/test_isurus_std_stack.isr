mod test_isurus_std_stack
import lib

pub fn test_std_stack_helpers() -> bool {
    if !is_success_status(200) { return false }
    if is_success_status(500) { return false }
    return api_route_matches("/v1/users/:id", "/v1/users/42")
}
