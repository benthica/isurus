fn main() {
    let a = "x".repeat(4096);
    let b = "y".repeat(2048);
    let mut total: u64 = 0;
    for _ in 0..250000 {
        total += a.len() as u64 + b.len() as u64;
    }
    println!("{}", total);
}
