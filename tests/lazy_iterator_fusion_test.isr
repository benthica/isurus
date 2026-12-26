mod lazy_iterator_fusion_test

fn check_int_fusion() -> bool {
    let nums = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]

    // Multi-stage chain: skip(1) -> [2..10], filter(even) -> [2,4,6,8,10],
    // map(*10) -> [20,40,60,80,100], take(3) -> [20,40,60]
    let out = nums.iter()
        .skip(1)
        .filter(|x| x % 2 == 0)
        .map(|x| x * 10)
        .take(3)
        .collect()
    if out.len() != 3 {
        return false
    }
    if out.get(0).unwrap_or(-1) != 20 {
        return false
    }
    if out.get(1).unwrap_or(-1) != 40 {
        return false
    }
    if out.get(2).unwrap_or(-1) != 60 {
        return false
    }

    // Zero-alloc sum (i64)
    let sum_i = nums.iter()
        .skip(1)
        .filter(|x| x % 2 == 0)
        .map(|x| x * 10)
        .take(3)
        .sum()
    if sum_i != 120 {
        return false
    }

    // Zero-alloc sum (f64)
    let floats = [1.5, 2.5, 3.0, 4.0]
    let sum_f = floats.iter()
        .filter(|x| x >= 2.0)
        .map(|x| x * 2.0)
        .sum()
    // (2.5 + 3.0 + 4.0) * 2.0 = 19.0
    if sum_f != 19.0 {
        return false
    }

    // Zero-alloc count
    let threshold = 4
    let cnt = nums.iter()
        .filter(|x| x > threshold)
        .take(4)
        .count()
    if cnt != 4 {
        return false
    }

    // Zero-alloc fold with capturing closure
    let weight = 3
    let base = 100
    let folded = nums.iter()
        .skip(2)
        .filter(|x| x % 2 == 1)
        .take(3)
        .fold(base, |acc, x| acc + x * weight)
    // skip(2)->[3..10], odd->[3,5,7,9], take(3)->[3,5,7], 100 + (3+5+7)*3 = 145
    if folded != 145 {
        return false
    }

    // Zero-alloc any / all (with capturing closures)
    let target = 60
    let missing = 999
    if !nums.iter().filter(|x| x % 2 == 0).map(|x| x * 10).any(|x| x == target) {
        return false
    }
    if nums.iter().filter(|x| x % 2 == 0).map(|x| x * 10).any(|x| x == missing) {
        return false
    }
    let min_mapped = 20
    if !nums.iter().filter(|x| x % 2 == 0).map(|x| x * 10).all(|x| x >= min_mapped) {
        return false
    }
    let strict_min = 40
    if nums.iter().filter(|x| x % 2 == 0).map(|x| x * 10).all(|x| x >= strict_min) {
        return false
    }

    // Zero-alloc find (hit & miss)
    let hit = nums.iter()
        .filter(|x| x % 2 == 0)
        .map(|x| x * 10)
        .find(|x| x >= 60)
    if hit.unwrap_or(-1) != 60 {
        return false
    }
    let miss = nums.iter()
        .filter(|x| x % 2 == 0)
        .map(|x| x * 10)
        .find(|x| x > missing)
    if miss.unwrap_or(-1) != -1 {
        return false
    }

    return true
}

fn check_str_fusion() -> bool {
    let words = ["alpha", "beta", "apricot", "avocado", "cherry"]
    let prefix = "a"
    let tag = "item:"

    let collected = words.iter()
        .filter(|w| w.starts_with(prefix))
        .map(|w| f"{tag}{w}")
        .collect()
    if collected.len() != 3 {
        return false
    }
    if collected.get(0).unwrap_or("") != "item:alpha" {
        return false
    }
    if collected.get(1).unwrap_or("") != "item:apricot" {
        return false
    }
    if collected.get(2).unwrap_or("") != "item:avocado" {
        return false
    }

    // Owned mapped strings dropped by skip / filter / take / find / any / all / count
    let trimmed = words.iter()
        .map(|w| f"{tag}{w}")
        .skip(1)
        .filter(|w| w.len() > 10)
        .take(1)
        .collect()
    if trimmed.len() != 1 {
        return false
    }
    if trimmed.get(0).unwrap_or("") != "item:apricot" {
        return false
    }

    let found_str = words.iter()
        .map(|w| f"{tag}{w}")
        .find(|w| w.ends_with("cado"))
    if found_str.unwrap_or("") != "item:avocado" {
        return false
    }

    let str_cnt = words.iter()
        .map(|w| f"{tag}{w}")
        .filter(|w| w.starts_with("item:a"))
        .count()
    if str_cnt != 3 {
        return false
    }

    if !words.iter().map(|w| f"{tag}{w}").any(|w| w.ends_with("cherry")) {
        return false
    }
    if !words.iter().map(|w| f"{tag}{w}").all(|w| w.starts_with(tag)) {
        return false
    }

    return true
}

pub fn test_lazy_iter_int_fusion() -> bool {
    return check_int_fusion()
}

pub fn test_lazy_iter_str_fusion() -> bool {
    return check_str_fusion()
}

pub fn main() uses [IO] {
    let ok_int = check_int_fusion()
    let ok_str = check_str_fusion()
    print(f"int={ok_int} str={ok_str}")
}
