mod isurus_iter

// Pure functional iterator & collection combinators for Isurus v3.2.0.
// Zero capabilities (`uses []`): deterministic, side-effect-free, safe under
// strict capability sandboxing.

pub struct PartitionI64 {
    matched: vec[i64],
    rest: vec[i64],
}

pub struct MinMaxI64 {
    min_val: i64,
    max_val: i64,
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn min_i64(a: i64, b: i64) -> i64
    uses []
{
    if a < b {
        return a
    }
    return b
}

// ---------------------------------------------------------------------------
// Combinators
// ---------------------------------------------------------------------------

/// Split `xs` into contiguous non-overlapping chunks of length `size`.
/// The final chunk may be shorter than `size`.
/// Returns an empty vector when `size <= 0` or `xs` is empty.
pub fn chunk_i64(xs: vec[i64], size: i64) -> vec[vec[i64]]
    uses []
{
    let mut out: vec[vec[i64]] = []
    let n = xs.len()
    if size <= 0 || n == 0 {
        return out
    }
    let mut i: i64 = 0
    while i < n {
        let mut chunk: vec[i64] = []
        let end = min_i64(i + size, n)
        let mut j = i
        while j < end {
            chunk.push(xs[j])
            j = j + 1
        }
        out.push(chunk)
        i = end
    }
    return out
}

/// Produce contiguous overlapping sliding windows of length `size` (step 1).
/// Returns an empty vector when `size <= 0` or `xs.len() < size`.
pub fn window_i64(xs: vec[i64], size: i64) -> vec[vec[i64]]
    uses []
{
    let mut out: vec[vec[i64]] = []
    let n = xs.len()
    if size <= 0 || n < size {
        return out
    }
    let last = n - size
    let mut i: i64 = 0
    while i <= last {
        let mut win: vec[i64] = []
        let mut j: i64 = 0
        while j < size {
            win.push(xs[i + j])
            j = j + 1
        }
        out.push(win)
        i = i + 1
    }
    return out
}

/// Element-wise sum of `a` and `b`, truncated to the shorter length.
pub fn zip_sum_i64(a: vec[i64], b: vec[i64]) -> vec[i64]
    uses []
{
    let mut out: vec[i64] = []
    let n = min_i64(a.len(), b.len())
    let mut i: i64 = 0
    while i < n {
        out.push(a[i] + b[i])
        i = i + 1
    }
    return out
}

/// Partition `xs` into `matched` (`x < threshold`) and `rest` (`x >= threshold`),
/// preserving relative order in both outputs.
pub fn partition_i64(xs: vec[i64], threshold: i64) -> PartitionI64
    uses []
{
    let mut matched: vec[i64] = []
    let mut rest: vec[i64] = []
    let n = xs.len()
    let mut i: i64 = 0
    while i < n {
        let v = xs[i]
        if v < threshold {
            matched.push(v)
        } else {
            rest.push(v)
        }
        i = i + 1
    }
    return PartitionI64 {
        matched: matched,
        rest: rest,
    }
}

/// Partition `xs` into `matched` (even values) and `rest` (odd values),
/// preserving relative order in both outputs.
pub fn partition_even_odd_i64(xs: vec[i64]) -> PartitionI64
    uses []
{
    let mut matched: vec[i64] = []
    let mut rest: vec[i64] = []
    let n = xs.len()
    let mut i: i64 = 0
    while i < n {
        let v = xs[i]
        if v % 2 == 0 {
            matched.push(v)
        } else {
            rest.push(v)
        }
        i = i + 1
    }
    return PartitionI64 {
        matched: matched,
        rest: rest,
    }
}

/// Remove consecutive duplicate elements from a sorted vector.
pub fn dedup_sorted_i64(xs: vec[i64]) -> vec[i64]
    uses []
{
    let mut out: vec[i64] = []
    let n = xs.len()
    if n == 0 {
        return out
    }
    let mut prev = xs[0]
    out.push(prev)
    let mut i: i64 = 1
    while i < n {
        let v = xs[i]
        if v != prev {
            out.push(v)
            prev = v
        }
        i = i + 1
    }
    return out
}

/// Inclusive running prefix sums: `[1, 2, 3] -> [1, 3, 6]`.
pub fn scan_prefix_sum(xs: vec[i64]) -> vec[i64]
    uses []
{
    let mut out: vec[i64] = []
    let n = xs.len()
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < n {
        acc = acc + xs[i]
        out.push(acc)
        i = i + 1
    }
    return out
}

/// Take leading elements strictly less than `limit`, stopping at the first
/// element `>= limit`.
pub fn take_while_lt(xs: vec[i64], limit: i64) -> vec[i64]
    uses []
{
    let mut out: vec[i64] = []
    let n = xs.len()
    let mut i: i64 = 0
    while i < n {
        let v = xs[i]
        if v < limit {
            out.push(v)
        } else {
            return out
        }
        i = i + 1
    }
    return out
}

/// Drop leading elements strictly less than `limit`, returning the remainder
/// starting at the first element `>= limit`.
pub fn drop_while_lt(xs: vec[i64], limit: i64) -> vec[i64]
    uses []
{
    let mut out: vec[i64] = []
    let n = xs.len()
    let mut i: i64 = 0
    while i < n && xs[i] < limit {
        i = i + 1
    }
    while i < n {
        out.push(xs[i])
        i = i + 1
    }
    return out
}

/// Interleave elements from `a` and `b` alternatingly (`a[0], b[0], a[1], b[1], ...`),
/// appending any trailing elements from the longer input.
pub fn interleave_i64(a: vec[i64], b: vec[i64]) -> vec[i64]
    uses []
{
    let mut out: vec[i64] = []
    let na = a.len()
    let nb = b.len()
    let mut i: i64 = 0
    while i < na || i < nb {
        if i < na {
            out.push(a[i])
        }
        if i < nb {
            out.push(b[i])
        }
        i = i + 1
    }
    return out
}

/// Count occurrences of each string in `items`.
pub fn frequency_count_str(items: vec[str]) -> map[str, i64]
    uses []
{
    let mut counts: map[str, i64] = map[str, i64]()
    let n = items.len()
    let mut i: i64 = 0
    while i < n {
        let k = items[i]
        let mut cur: i64 = 0
        match counts.get(k) {
            Some(v) => cur = v,
            None => cur = 0,
        }
        counts.set(k, cur + 1)
        i = i + 1
    }
    return counts
}

/// Compute dot product of `a` and `b` over `min(a.len(), b.len())` elements.
pub fn dot_product_i64(a: vec[i64], b: vec[i64]) -> i64
    uses []
{
    let n = min_i64(a.len(), b.len())
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < n {
        acc = acc + (a[i] * b[i])
        i = i + 1
    }
    return acc
}

/// Return `Some(MinMaxI64)` for non-empty `xs`, or `None` when empty.
pub fn minmax_i64(xs: vec[i64]) -> opt[MinMaxI64]
    uses []
{
    let n = xs.len()
    if n == 0 {
        return None
    }
    let first = xs[0]
    let mut mn = first
    let mut mx = first
    let mut i: i64 = 1
    while i < n {
        let v = xs[i]
        if v < mn {
            mn = v
        }
        if v > mx {
            mx = v
        }
        i = i + 1
    }
    return Some(MinMaxI64 {
        min_val: mn,
        max_val: mx,
    })
}

// ---------------------------------------------------------------------------
// Unit tests (run with `isurus test`)
// ---------------------------------------------------------------------------

pub fn test_chunk_i64() {
    let empty: vec[i64] = []
    assert_eq(chunk_i64(empty, 3).len(), 0)
    assert_eq(chunk_i64([1, 2, 3], 0).len(), 0)
    assert_eq(chunk_i64([1, 2, 3], -2).len(), 0)

    let single = chunk_i64([42], 3)
    assert_eq(single.len(), 1)
    assert_eq(single[0].len(), 1)
    assert_eq(single[0][0], 42)

    let chunks = chunk_i64([1, 2, 3, 4, 5], 2)
    assert_eq(chunks.len(), 3)
    assert_eq(chunks[0].len(), 2)
    assert_eq(chunks[0][0], 1)
    assert_eq(chunks[0][1], 2)
    assert_eq(chunks[1][0], 3)
    assert_eq(chunks[1][1], 4)
    assert_eq(chunks[2].len(), 1)
    assert_eq(chunks[2][0], 5)

    let exact = chunk_i64([10, 20, 30, 40], 4)
    assert_eq(exact.len(), 1)
    assert_eq(exact[0].len(), 4)
}

pub fn test_window_i64() {
    let empty: vec[i64] = []
    assert_eq(window_i64(empty, 2).len(), 0)
    assert_eq(window_i64([1, 2], 0).len(), 0)
    assert_eq(window_i64([1, 2], 3).len(), 0)

    let wins = window_i64([1, 2, 3, 4], 3)
    assert_eq(wins.len(), 2)
    assert_eq(wins[0][0], 1)
    assert_eq(wins[0][1], 2)
    assert_eq(wins[0][2], 3)
    assert_eq(wins[1][0], 2)
    assert_eq(wins[1][1], 3)
    assert_eq(wins[1][2], 4)

    let unit_wins = window_i64([7, 8], 1)
    assert_eq(unit_wins.len(), 2)
    assert_eq(unit_wins[0][0], 7)
    assert_eq(unit_wins[1][0], 8)
}

pub fn test_zip_sum_i64() {
    let empty: vec[i64] = []
    assert_eq(zip_sum_i64(empty, [1, 2]).len(), 0)
    assert_eq(zip_sum_i64([1, 2], empty).len(), 0)

    let out = zip_sum_i64([1, 2, 3, 99], [10, 20, 30])
    assert_eq(out.len(), 3)
    assert_eq(out[0], 11)
    assert_eq(out[1], 22)
    assert_eq(out[2], 33)
}

pub fn test_partition_i64() {
    let empty: vec[i64] = []
    let p_empty = partition_i64(empty, 10)
    assert_eq(p_empty.matched.len(), 0)
    assert_eq(p_empty.rest.len(), 0)

    let p = partition_i64([5, 1, 10, 3, 20, 9], 10)
    assert_eq(p.matched.len(), 4)
    assert_eq(p.matched[0], 5)
    assert_eq(p.matched[1], 1)
    assert_eq(p.matched[2], 3)
    assert_eq(p.matched[3], 9)
    assert_eq(p.rest.len(), 2)
    assert_eq(p.rest[0], 10)
    assert_eq(p.rest[1], 20)

    let pe = partition_even_odd_i64([1, 2, 3, 4, 5, 6])
    assert_eq(pe.matched.len(), 3)
    assert_eq(pe.matched[0], 2)
    assert_eq(pe.matched[2], 6)
    assert_eq(pe.rest.len(), 3)
    assert_eq(pe.rest[0], 1)
    assert_eq(pe.rest[2], 5)
}

pub fn test_dedup_sorted_i64() {
    let empty: vec[i64] = []
    assert_eq(dedup_sorted_i64(empty).len(), 0)

    let single = dedup_sorted_i64([5])
    assert_eq(single.len(), 1)
    assert_eq(single[0], 5)

    let out = dedup_sorted_i64([1, 1, 2, 3, 3, 3, 4, 4, 5])
    assert_eq(out.len(), 5)
    assert_eq(out[0], 1)
    assert_eq(out[1], 2)
    assert_eq(out[2], 3)
    assert_eq(out[3], 4)
    assert_eq(out[4], 5)

    let all_same = dedup_sorted_i64([9, 9, 9, 9])
    assert_eq(all_same.len(), 1)
    assert_eq(all_same[0], 9)
}

pub fn test_scan_prefix_sum() {
    let empty: vec[i64] = []
    assert_eq(scan_prefix_sum(empty).len(), 0)

    let single = scan_prefix_sum([-7])
    assert_eq(single.len(), 1)
    assert_eq(single[0], -7)

    let out = scan_prefix_sum([1, 2, 3, -1, 5])
    assert_eq(out.len(), 5)
    assert_eq(out[0], 1)
    assert_eq(out[1], 3)
    assert_eq(out[2], 6)
    assert_eq(out[3], 5)
    assert_eq(out[4], 10)
}

pub fn test_take_and_drop_while_lt() {
    let empty: vec[i64] = []
    assert_eq(take_while_lt(empty, 5).len(), 0)
    assert_eq(drop_while_lt(empty, 5).len(), 0)

    let xs = [1, 2, 3, 10, 1, 2]
    let taken = take_while_lt(xs, 5)
    assert_eq(taken.len(), 3)
    assert_eq(taken[0], 1)
    assert_eq(taken[2], 3)

    let dropped = drop_while_lt(xs, 5)
    assert_eq(dropped.len(), 3)
    assert_eq(dropped[0], 10)
    assert_eq(dropped[1], 1)
    assert_eq(dropped[2], 2)

    assert_eq(take_while_lt([10, 20], 5).len(), 0)
    assert_eq(drop_while_lt([10, 20], 5).len(), 2)
    assert_eq(take_while_lt([1, 2, 3], 100).len(), 3)
    assert_eq(drop_while_lt([1, 2, 3], 100).len(), 0)
}

pub fn test_interleave_i64() {
    let empty: vec[i64] = []
    assert_eq(interleave_i64(empty, empty).len(), 0)

    let left_only = interleave_i64([1, 2], empty)
    assert_eq(left_only.len(), 2)
    assert_eq(left_only[0], 1)
    assert_eq(left_only[1], 2)

    let mixed = interleave_i64([1, 3, 5], [2, 4, 6, 8, 10])
    assert_eq(mixed.len(), 8)
    assert_eq(mixed[0], 1)
    assert_eq(mixed[1], 2)
    assert_eq(mixed[2], 3)
    assert_eq(mixed[3], 4)
    assert_eq(mixed[4], 5)
    assert_eq(mixed[5], 6)
    assert_eq(mixed[6], 8)
    assert_eq(mixed[7], 10)
}

pub fn test_frequency_count_str() {
    let empty: vec[str] = []
    let m0 = frequency_count_str(empty)
    match m0.get("a") {
        Some(_v) => assert(false),
        None => assert(true),
    }

    let items: vec[str] = ["apple", "banana", "apple", "cherry", "banana", "apple"]
    let counts = frequency_count_str(items)
    match counts.get("apple") {
        Some(v) => assert_eq(v, 3),
        None => assert(false),
    }
    match counts.get("banana") {
        Some(v) => assert_eq(v, 2),
        None => assert(false),
    }
    match counts.get("cherry") {
        Some(v) => assert_eq(v, 1),
        None => assert(false),
    }
    match counts.get("durian") {
        Some(_v) => assert(false),
        None => assert(true),
    }
}

pub fn test_dot_product_i64() {
    let empty: vec[i64] = []
    assert_eq(dot_product_i64(empty, [1, 2, 3]), 0)
    assert_eq(dot_product_i64([1, 2, 3], empty), 0)
    assert_eq(dot_product_i64([2, 3, 4], [5, 6, 7]), 56)
    assert_eq(dot_product_i64([1, -2, 3, 100], [4, 5, 6]), 12)
}

pub fn test_minmax_i64() {
    let empty: vec[i64] = []
    match minmax_i64(empty) {
        Some(_mm) => assert(false),
        None => assert(true),
    }

    match minmax_i64([42]) {
        Some(mm) => {
            assert_eq(mm.min_val, 42)
            assert_eq(mm.max_val, 42)
        }
        None => assert(false),
    }

    match minmax_i64([3, -10, 7, 19, 0, -2]) {
        Some(mm) => {
            assert_eq(mm.min_val, -10)
            assert_eq(mm.max_val, 19)
        }
        None => assert(false),
    }
}
