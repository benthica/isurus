mod modeling

pub struct Point {
    x: i64,
    y: i64,
}

pub enum ParseRes {
    Ok(i64),
    Empty,
    Err(str),
}

pub fn manhattan(p: Point) -> i64
    post (d) => d >= 0
{
    let mut ax = p.x
    if ax < 0 {
        ax = -ax
    }
    let mut ay = p.y
    if ay < 0 {
        ay = -ay
    }
    return ax + ay
}

pub fn parse_port(raw: i64) -> ParseRes {
    if raw == 0 {
        return ParseRes.Empty
    }
    if raw < 0 || raw > 65535 {
        return ParseRes.Err("port out of range")
    }
    return ParseRes.Ok(raw)
}

pub fn main()
    uses [IO]
{
    let p = Point { x: 3, y: -4 }
    print_i64(manhattan(p))
    let r = parse_port(8080)
    match r {
        ParseRes.Ok(port) => {
            print("port ok:")
            print_i64(port)
        }
        ParseRes.Empty => print("empty"),
        ParseRes.Err(msg) => print(msg),
    }
}
