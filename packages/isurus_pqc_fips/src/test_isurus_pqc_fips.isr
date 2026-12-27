mod test_isurus_pqc_fips
import lib

pub fn test_fips_approved_suites() -> bool {
    if !is_fips_approved_suite("ML-DSA-65") { return false }
    if !is_fips_approved_suite("ML-KEM-768") { return false }
    return !is_fips_approved_suite("UNKNOWN-ALGO")
}
