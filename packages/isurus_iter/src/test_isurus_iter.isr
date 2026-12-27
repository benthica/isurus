mod test_isurus_iter
import lib

pub fn test_chunk_and_zip_sum() -> bool {
    let xs: vec[i64] = [1, 2, 3, 4]
    let chunks = chunk_i64(xs, 2)
    if chunks.len() != 2 { return false }
    let a: vec[i64] = [10, 20]
    let b: vec[i64] = [1, 2]
    let sums = zip_sum_i64(a, b)
    return sums.len() == 2
}
