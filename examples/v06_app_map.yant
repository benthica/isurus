mod v06_app
import v06_math

pub fn score_map_demo() -> i64 {
    let mut scores = map[str, i64]()
    scores.set("alice", 80)
    scores.set("bob", 95)
    let snap = scores
    scores.set("alice", 100)
    let a = match scores.get("alice") { Some(v) => v, None => 0 }
    let snap_a = match snap.get("alice") { Some(v) => v, None => 0 }
    let removed = match scores.remove("bob") { Some(v) => v, None => 0 }
    return a * 10000 + snap_a * 100 + removed
}

pub fn main()
    uses [IO]
{
    let s = Score { base: 40, bonus: 15 }
    print_i64(total_score(s))
    let packed = score_map_demo()
    print_i64(packed)
    print_i64(rc_live())
    print_bool(rc_reuses() > 0)
}
