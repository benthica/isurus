const samples = {
  hello: `mod hello

fn square(n: i64) -> i64 {
    return n * n
}

pub fn main() uses [IO] {
    let number = 7
    print("Hello, Isurus!")
    print_i64(square(number))
}`,
  loop: `mod countdown

pub fn main() uses [IO] {
    let mut n = 5
    while n > 0 {
        print_i64(n)
        n = n - 1
    }
    print("Liftoff!")
}`,
  contract: `mod tickets

fn price(count: i64) -> i64
    pre count > 0
    post (total) => total >= 0
{
    return count * 20
}

pub fn main() uses [IO] {
    print_i64(price(3))
}`,
  missing: `mod permissions

pub fn main() {
    print("Hello, Isurus!")
}`,
  types: `mod types

fn count() -> i64 {
    return false
}

pub fn main() uses [IO] {
    print_i64(count())
}`
};
