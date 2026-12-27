mod str_search

pub fn main() -> i64
    uses [IO]
{
    let mut s = ""
    let mut hits = 0
    let mut i = 0
    while i < 20000 {
        s = str_concat(s, "abcdefgh")
        if str_contains(s, "ghz") {
            hits = hits + 1
        }
        i = i + 1
    }
    print(i64_to_str(str_len(s) + hits))
    return 0
}
