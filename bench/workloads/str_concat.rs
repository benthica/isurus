fn main() {
    let mut s = String::new();
    for _ in 0..30000 {
        s.push_str("ab");
    }
    println!("{}", s.len());
}
