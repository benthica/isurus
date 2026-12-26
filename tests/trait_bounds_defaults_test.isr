mod trait_bounds_defaults_test

trait Describable {
    fn name(self: Self) -> str
    fn describe(self: Self) -> str {
        return str_concat("item:", self.name())
    }
}

trait Scoreable {
    fn score(self: Self) -> i64
}

struct DefaultItem {
    label: str,
    pts: i64,
}

struct CustomItem {
    label: str,
    pts: i64,
}

struct DefaultItemB {
    label: str,
    pts: i64,
}

impl Describable for DefaultItem {
    fn name(self: DefaultItem) -> str {
        return self.label
    }
}

impl Scoreable for DefaultItem {
    fn score(self: DefaultItem) -> i64 {
        return self.pts
    }
}

impl Describable for DefaultItemB {
    fn name(self: DefaultItemB) -> str {
        return self.label
    }
}

impl Describable for CustomItem {
    fn name(self: CustomItem) -> str {
        return self.label
    }
    fn describe(self: CustomItem) -> str {
        return str_concat("custom:", self.label)
    }
}

impl Scoreable for CustomItem {
    fn score(self: CustomItem) -> i64 {
        return self.pts * 2
    }
}

fn show[T: Describable](x: T) -> str {
    return x.describe()
}

fn tag[T: Describable + Scoreable](x: T) -> str {
    let d: str = x.describe()
    let s: str = i64_to_str(x.score())
    return f"{d}#{s}"
}

fn test_default_method_inherited_and_overridden() -> bool {
    let a: DefaultItem = DefaultItem { label: "alpha", pts: 10 }
    let b: DefaultItemB = DefaultItemB { label: "beta", pts: 20 }
    let c: CustomItem = CustomItem { label: "gamma", pts: 15 }
    return a.describe() == "item:alpha" && b.describe() == "item:beta" && c.describe() == "custom:gamma"
}

fn test_single_and_multi_bounds() -> bool {
    let a: DefaultItem = DefaultItem { label: "alpha", pts: 10 }
    let c: CustomItem = CustomItem { label: "gamma", pts: 15 }
    return show(a) == "item:alpha" && show(c) == "custom:gamma" && tag(a) == "item:alpha#10" && tag(c) == "custom:gamma#30"
}

pub fn main() -> i64 uses [IO] {
    if !test_default_method_inherited_and_overridden() {
        print("FAIL: default_method_inherited_and_overridden")
        return 1
    }
    if !test_single_and_multi_bounds() {
        print("FAIL: single_and_multi_bounds")
        return 2
    }
    let a: DefaultItem = DefaultItem { label: "ok", pts: 7 }
    let c: CustomItem = CustomItem { label: "hi", pts: 9 }
    print(tag(a))
    print(tag(c))
    return 0
}
