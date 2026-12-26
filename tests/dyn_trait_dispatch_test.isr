mod dyn_trait_dispatch_test

struct Rect {
    w: i64,
    h: i64,
}

struct Square {
    side: i64,
}

trait Shape {
    fn area(self: Self) -> i64
    fn scaled_area(self: Self, factor: i64) -> i64
}

impl Shape for Rect {
    fn area(self: Rect) -> i64 {
        return self.w * self.h
    }
    fn scaled_area(self: Rect, factor: i64) -> i64 {
        return self.w * self.h * factor
    }
}

impl Shape for Square {
    fn area(self: Square) -> i64 {
        return self.side * self.side
    }
    fn scaled_area(self: Square, factor: i64) -> i64 {
        return self.side * self.side * factor
    }
}

struct FormalGreeter {
    prefix: str,
    name: str,
}

struct CasualGreeter {
    name: str,
}

trait Greeter {
    fn greet(self: Self) -> str
}

impl Greeter for FormalGreeter {
    fn greet(self: FormalGreeter) -> str {
        return str_concat(self.prefix, self.name)
    }
}

impl Greeter for CasualGreeter {
    fn greet(self: CasualGreeter) -> str {
        return str_concat("hey ", self.name)
    }
}

fn describe(s: dyn Shape) -> i64 {
    return s.area()
}

fn describe_scaled(s: dyn Shape, factor: i64) -> i64 {
    return s.scaled_area(factor)
}

fn invoke_greet(g: dyn Greeter) -> str {
    return g.greet()
}

fn make_shape(is_rect: bool) -> dyn Shape {
    if is_rect {
        let r = Rect { w: 4, h: 5 }
        return r
    } else {
        return Square { side: 6 }
    }
}

fn make_greeter(formal: bool, who: str) -> dyn Greeter {
    if formal {
        return FormalGreeter { prefix: "hello ", name: who }
    }
    let c = CasualGreeter { name: who }
    return c
}

pub fn test_dyn_let_and_alias() -> bool {
    let r = Rect { w: 3, h: 7 }
    let d1: dyn Shape = r
    let d2: dyn Shape = d1
    return d1.area() == 21 && d2.scaled_area(2) == 42
}

pub fn test_dyn_param_dispatch() -> bool {
    let r = Rect { w: 5, h: 6 }
    let s = Square { side: 4 }
    return describe(r) == 30 && describe(s) == 16 && describe_scaled(s, 3) == 48
}

pub fn test_dyn_vec_heterogeneous() -> bool {
    let mut shapes: vec[dyn Shape] = []
    let r1 = Rect { w: 2, h: 3 }
    let s1 = Square { side: 5 }
    shapes.push(r1)
    shapes.push(s1)
    shapes.push(Rect { w: 10, h: 2 })
    let mut total: i64 = 0
    for sh in shapes {
        total = total + sh.area()
    }
    return total == 51
}

pub fn test_dyn_return_and_str_rc() -> bool {
    let s1: dyn Shape = make_shape(true)
    let s2: dyn Shape = make_shape(false)
    let g1: dyn Greeter = make_greeter(true, "Ada")
    let g2: dyn Greeter = make_greeter(false, "Bob")
    let ok_shapes = s1.area() == 20 && s2.area() == 36
    let ok_greets = str_eq(invoke_greet(g1), "hello Ada") && str_eq(invoke_greet(g2), "hey Bob")
    let direct_g = FormalGreeter { prefix: "hi ", name: "Linus" }
    let ok_direct = str_eq(invoke_greet(direct_g), "hi Linus")
    return ok_shapes && ok_greets && ok_direct
}

pub fn main() uses [IO] {
    let t1 = test_dyn_let_and_alias()
    let t2 = test_dyn_param_dispatch()
    let t3 = test_dyn_vec_heterogeneous()
    let t4 = test_dyn_return_and_str_rc()
    if t1 && t2 && t3 && t4 {
        print("ALL DYN TRAIT TESTS PASSED")
    } else {
        print("DYN TRAIT TEST FAILED")
    }
}
