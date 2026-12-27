mod test_isurus_errors
import lib

pub fn test_error_kind_defaults() -> bool {
    let st = error_kind_http_status(ErrorKind.NotFound)
    if st != 404 { return false }
    return error_kind_retryable(ErrorKind.Unavailable)
}
