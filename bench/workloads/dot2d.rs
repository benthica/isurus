fn main() {
    let mut total: i64 = 0;
    for i in 1..=908i64 {
        let x = i;
        let y = i + 19350;
        total += x * y;
    }
    println!("{}", total);
}
