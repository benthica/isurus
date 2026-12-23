mod bad_secret_leak

// Intentional compile-time failure demo:
// passing secret[str] directly to ws_encode_text_frame / stdout_write MUST be rejected
// with E216_SECRET_LEAK (or E220_MISSING_DECLASSIFY).
pub fn main()
    uses [IO, Crypto.HardwareKey]
{
    match hwkey_seal("top-secret-token") {
        Ok(sealed) => {
            match hwkey_unseal(sealed) {
                Ok(raw) => {
                    let tok: secret[str] = secret(raw)
                    stdout_write(ws_encode_text_frame(tok))
                }
                Err(_) => return,
            }
        }
        Err(_) => return,
    }
}
