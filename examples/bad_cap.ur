mod bad_cap

// Missing `uses [IO]` — caught by `ur check --ai examples/bad_cap.ur`
pub fn leak() -> unit {
    print("should fail capability check")
}
