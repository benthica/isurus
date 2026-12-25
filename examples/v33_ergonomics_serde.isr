mod v33_ergonomics_serde

#[derive(Json)]
enum Status {
    Idle,
    Active(u32),
    Alert(str),
}

#[derive(Json)]
struct Telemetry {
    version: u8,
    seq: u32,
    uptime_ms: u64,
    temp_c: f32,
    status: Status,
    counters: map[str, u32],
}

pub fn main()
    uses [IO]
{
    let mut sum: i64 = 0
    for i in 0..=3 {
        sum = sum + i
    }
    print(f"range_sum(0..=3)={sum}")
    let mut counters: map[str, u32] = map[str, u32]()
    counters.set("ok", 12)
    counters.set("retry", 2)
    let mut total_events: u32 = 0
    for (k, v) in counters {
        total_events = total_events + v
        print(f"counter[{k}]={v}")
    }
    let mut key: bytes[4] = bytes_zero()
    key.set(0, 10)
    key.set(1, 20)
    key.set(2, 30)
    key.set(3, 40)
    let mut byte_sum: u32 = 0
    for b in key {
        byte_sum = byte_sum + u32_from_u8(b)
    }
    let ver: u8 = 3
    let seq: u32 = 42
    let uptime: u64 = 9001
    let temp: f32 = 36.5
    let packet = Telemetry { version: ver, seq: seq, uptime_ms: uptime, temp_c: temp, status: Status.Active(seq), counters: counters }
    let json = Telemetry_to_json(packet)
    print(f"encoded={json}")
    print(f"{{summary: events={total_events}, bytes_sum={byte_sum}}}")
    match Telemetry_from_json(json) {
        Ok(decoded) => {
            let re = Telemetry_to_json(decoded)
            if str_eq(re, json) {
                print(f"roundtrip=ok seq={decoded.seq}")
            } else {
                print("roundtrip=mismatch")
            }
        }
        Err(err) => print(f"roundtrip=err:{err}"),
    }
    let idle = Status.Idle
    let alert = Status.Alert("overheat")
    print(f"enum_idle={Status_to_json(idle)} enum_alert={Status_to_json(alert)}")
}

fn u32_from_u8(b: u8) -> u32 {
    let i = u8_to_i64(b)
    let mut acc: u32 = 0
    for _ in 0..i {
        acc = acc + 1
    }
    return acc
}
