mod v07_proc_http

pub fn check_proc() -> res[str, str]
    uses [Proc]
{
    let out = proc_run("echo isurus-proc-ok")?
    let code = proc_status("echo ok")?
    if code == 0 {
        return Ok(str_trim(out))
    }
    return Err("non-zero status")
}

pub fn check_http() -> res[str, str]
    uses [Env, Net.Http]
{
    match env_get("ISURUS_TEST_HTTP_URL") {
        Some(url) => {
            let body = http_get(url)?
            return Ok(body)
        }
        None => return Ok("no-http-url"),
    }
    return Ok("no-http-url")
}

pub fn main()
    uses [IO, Env, Proc, Net.Http]
{
    match check_proc() {
        Ok(s) => print(s),
        Err(e) => print(e),
    }
    match check_http() {
        Ok(b) => print(b),
        Err(e) => print(e),
    }
}
