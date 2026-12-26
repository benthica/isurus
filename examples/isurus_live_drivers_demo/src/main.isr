mod live_drivers_demo

// Wave 12 Track 1 Demo: Live TCP PG, Redis, and HTTP built-ins with uses [Net, IO]

fn run_demo() -> res[str, str] uses [Net, IO] {
    let pg = pg_query("127.0.0.1", 5432, "postgres", "appdb", "SELECT 1 AS ok")
    print(str_concat("pg: ", pg.unwrap_or("offline")))

    let rd = redis_cmd("127.0.0.1", 6379, "PING", "", "")
    print(str_concat("redis: ", rd.unwrap_or("offline")))

    let ht = http_live_request("127.0.0.1", 8080, "GET", "/health", "")
    print(str_concat("http: ", ht.unwrap_or("offline")))

    return Ok("done")
}

fn main() uses [Net, IO] {
    let _r = run_demo()
}
