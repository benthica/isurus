fn build(appends: i64) -> String {
    let mut s = String::new();
    for _ in 0..appends {
        s.push_str("abcdef");
    }
    s
}

fn main() {
    let mut total: i64 = 0;
    for round in 0..2200_i64 {
        total += build(100000 + round).len() as i64;
    }
    println!("{}", total);
}
