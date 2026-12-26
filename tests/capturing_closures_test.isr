mod capturing_closures_test

struct Affine {
    factor: i64,
    offset: i64,
}

fn check_int_captures() -> bool {
    let xs = [1, 2, 3, 4, 5, 6]
    let factor = 3
    let offset = 1
    let mapped = xs.map(|x| x * factor + offset)
    // mapped = [4, 7, 10, 13, 16, 19], sum = 69
    let sum_mapped = mapped.fold(0, |a, b| a + b)
    if sum_mapped != 69 {
        return false
    }

    let threshold = 4
    let filtered = xs.filter(|x| x >= threshold)
    // filtered = [4, 5, 6]
    if filtered.len() != 3 {
        return false
    }

    let weight = 2
    let base = 10
    let weighted_sum = xs.fold(base, |acc, x| acc + x * weight)
    // 10 + (1+2+3+4+5+6)*2 = 10 + 42 = 52
    if weighted_sum != 52 {
        return false
    }

    let target = 5
    let missing = 99
    if !xs.any(|x| x == target) {
        return false
    }
    if xs.any(|x| x == missing) {
        return false
    }

    let lo = 1
    let hi = 6
    if !xs.all(|x| x >= lo && x <= hi) {
        return false
    }
    let tight_lo = 2
    if xs.all(|x| x >= tight_lo) {
        return false
    }

    // find
    let found = xs.find(|x| x >= threshold)
    if found.unwrap_or(-1) != 4 {
        return false
    }
    let not_found = xs.find(|x| x > missing)
    if not_found.unwrap_or(-1) != -1 {
        return false
    }

    // count
    let cnt = xs.count(|x| x >= threshold)
    if cnt != 3 {
        return false
    }
    let cnt_none = xs.count(|x| x > missing)
    if cnt_none != 0 {
        return false
    }

    // flat_map capturing outer offset
    let delta = 10
    let flat = [1, 2, 3].flat_map(|x| [x, x + delta])
    // [1, 11, 2, 12, 3, 13], len = 6, sum = 42
    if flat.len() != 6 {
        return false
    }
    if flat.fold(0, |a, b| a + b) != 42 {
        return false
    }

    // chained capturing closures
    let min_v = 2
    let scale = 4
    let chain_base = 5
    let chained = xs.filter(|x| x > min_v).map(|x| x * scale).fold(chain_base, |a, b| a + b)
    // filter -> [3,4,5,6], map -> [12,16,20,24], fold -> 5 + 72 = 77
    if chained != 77 {
        return false
    }

    // bool capture
    let keep_even = true
    let parity_cnt = xs.count(|x| {
        if keep_even {
            return x % 2 == 0
        } else {
            return x % 2 != 0
        }
    })
    if parity_cnt != 3 {
        return false
    }

    // struct capture
    let cfg = Affine { factor: 2, offset: 3 }
    let s_mapped = [1, 2, 3].map(|x| x * cfg.factor + cfg.offset)
    // [5, 7, 9], sum = 21
    if s_mapped.fold(0, |a, b| a + b) != 21 {
        return false
    }

    return true
}

fn check_str_captures() -> bool {
    let words = ["alpha", "beta", "apricot", "cherry"]
    let prefix = "a"
    let tag = "item:"

    let a_cnt = words.count(|w| w.starts_with(prefix))
    if a_cnt != 2 {
        return false
    }

    let found_str = words.filter(|w| w.starts_with(prefix)).find(|w| w.len() > 5)
    if found_str.unwrap_or("") != "apricot" {
        return false
    }

    let tagged = words.map(|w| f"{tag}{w}")
    if tagged.len() != 4 {
        return false
    }
    if tagged.get(0).unwrap_or("") != "item:alpha" {
        return false
    }
    if tagged.get(3).unwrap_or("") != "item:cherry" {
        return false
    }

    let expanded = ["x", "y"].flat_map(|w| [tag, w])
    if expanded.len() != 4 {
        return false
    }
    if expanded.get(0).unwrap_or("") != "item:" {
        return false
    }
    if expanded.get(1).unwrap_or("") != "x" {
        return false
    }

    return true
}

pub fn test_capturing_int_and_hof() -> bool {
    return check_int_captures()
}

pub fn test_capturing_str_and_fstr() -> bool {
    return check_str_captures()
}

pub fn main() uses [IO] {
    let ok_int = check_int_captures()
    let ok_str = check_str_captures()
    print(f"int={ok_int} str={ok_str}")
}
