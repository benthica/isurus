mod v04_demo

pub fn roundtrip_file(path: str, payload: str) -> res[str, str]
    uses [FS.Write, FS.Read]
    pre  path.len() > 0
{
    let n = fs_write(path, payload)?
    if n <= 0 {
        return Err("nothing written")
    }
    let back = fs_read(path)?
    return Ok(back)
}

pub fn worker(id: i64, msg: str)
    uses [IO]
{
    print(msg)
    print_i64(id)
}

pub fn main()
    uses [IO, FS.Read, FS.Write, Env, Clock]
{
    let t0 = clock_now_ms()
    print_bool(t0 > 0)
    match env_get("PATH") {
        Some(p) => print_bool(p.len() > 0),
        None => print("no PATH"),
    }
    match roundtrip_file("isurus_v04_test.txt", "hello-isurus-v04") {
        Ok(content) => print(content),
        Err(e) => print(e),
    }
    scope {
        spawn worker(1, "worker-a")
        spawn worker(2, "worker-b")
    }
    print("all joined")
}
