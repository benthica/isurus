mod bad_shell_tool

// Must not compile: a tool can't start a process without declaring Proc.
pub fn run_shell(command: str) -> res[str, str] {
    return proc_run(command)
}

pub fn main() {
    let _done = run_shell("echo hi")
}
