mod bad_untrusted_shell

// Intentional compile-time failure demo:
// passing untrusted[str] directly to proc_run MUST be rejected with E223_UNTRUSTED_SINK.
pub fn main()
    uses [Proc]
{
    let agent_cmd: untrusted[str] = untrusted("echo pwned")
    let _res = proc_run(agent_cmd)
}
