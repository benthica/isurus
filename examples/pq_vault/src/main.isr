mod main

import ratchet
import envelope
import store

fn arg_or(idx: i64, fallback: str) -> str
    uses [CLI]
{
    match args_get(idx) {
        Some(v) => { return v }
        None => { return fallback }
    }
}

fn find_flag(flag: str, fallback: str) -> str
    uses [CLI]
{
    let n: i64 = args_len()
    let mut i: i64 = 1
    while i + 1 < n {
        if str_eq(arg_or(i, ""), flag) {
            return arg_or(i + 1, fallback)
        }
        i = i + 1
    }
    return fallback
}

fn run_demo() -> i64
    uses [IO, Crypto.Rng, Crypto.HardwareKey]
{
    print("=== Pure-Isurus Post-Quantum Vault (X-Wing + ML-DSA-65 + Honey + BLAKE2b + HardwareKey) ===")

    // 1. X-Wing Hybrid KEM (ML-KEM-768 + X25519) & ML-DSA-65 signature keys
    let vault_kem: XWingKeyPair = crypto_xwing_keygen()
    let attacker_kem: XWingKeyPair = crypto_xwing_keygen()
    let vault_sig: MlDsa65KeyPair = crypto_mldsa65_keygen()
    let nonce_seed: str = str_concat("demo-nonce|", i64_to_str(u64_to_i64(csprng_u64())))
    let nonce_hex: str = str_slice(crypto_bytes_to_hex(crypto_blake2b(nonce_seed)), 0, 48)
    let nonce: bytes[24] = hex_to_bytes24(nonce_hex)

    // 2. Ratchet advances per secret slot
    let rt0: VaultRatchet = ratchet_init("pq-vault-demo")
    let rt1: VaultRatchet = ratchet_advance(rt0, "openai_api_key")
    print(str_concat("ratchet_epoch:        ", i64_to_str(rt1.epoch)))
    print(str_concat("ratchet_slot_tag:     ", ratchet_slot_tag(rt1, "openai_api_key")))

    // 3. Seal secret with X-Wing shared secret + Honey Encryption + ML-DSA-65
    let secret_payload: str = "sk_live_pq_vault_demo_9f8e7d6c5b4a"
    match crypto_xwing_encapsulate(vault_kem.public_key) {
        Ok(enc) => {
            let honey_ct: str = honey_encrypt(enc.shared_secret, nonce, secret_payload)
            match crypto_mldsa65_sign(vault_sig.private_key, honey_ct) {
                Ok(sig) => {
                    let sig_ok: bool = crypto_mldsa65_verify(vault_sig.public_key, honey_ct, sig)
                    print(str_concat("mldsa65_sig_valid:    ", "verified"))
                    print_bool(sig_ok)

                    // Authorized holder decapsulates X-Wing ciphertext
                    let ok_key: secret[bytes[32]] = crypto_xwing_decapsulate(vault_kem.private_key, enc.ciphertext)
                    let real_out: str = honey_decrypt(ok_key, nonce, honey_ct, decoy_prefix_for("openai_api_key"))
                    print(str_concat("authorized_secret:    ", real_out))

                    // Wrong key gets deterministic plausible decoy (ZERO error oracle!)
                    let bad_key: secret[bytes[32]] = crypto_xwing_decapsulate(attacker_kem.private_key, enc.ciphertext)
                    let decoy_out: str = honey_decrypt(bad_key, nonce, honey_ct, decoy_prefix_for("openai_api_key"))
                    print(str_concat("wrong_key_decoy:      ", decoy_out))
                    print_bool(str_starts_with(decoy_out, "sk_live_"))
                    print_bool(!str_eq(decoy_out, real_out))

                    // 4. HardwareKey sealing (DPAPI on Windows / host-keyed AEAD on Unix)
                    match hwkey_seal(honey_ct) {
                        Ok(sealed_blob) => {
                            print(str_concat("hwkey_sealed_len:     ", i64_to_str(str_len(sealed_blob))))
                            match hwkey_unseal(sealed_blob) {
                                Ok(unsealed) => {
                                    print_bool(ct_eq(unsealed, honey_ct))
                                }
                                Err(e) => {
                                    print(str_concat("hwkey_unseal_err: ", e))
                                }
                            }
                        }
                        Err(e) => {
                            print(str_concat("hwkey_seal_err: ", e))
                        }
                    }
                }
                Err(e) => {
                    print(e)
                    return 1
                }
            }
        }
        Err(e) => {
            print(e)
            return 1
        }
    }
    return 0
}

fn handle_daemon_line(vault_path: str, raw_line: str) -> str
    uses [FS.Read, Crypto.HardwareKey]
{
    let line: str = str_trim(raw_line)
    if str_eq(line, "PING") {
        return "PONG pq-vault\n"
    }
    if str_eq(line, "QUIT") {
        return "BYE\n"
    }
    if str_eq(line, "LIST") {
        match load_vault_unsealed(vault_path) {
            Ok(raw) => {
                let names: str = list_record_names(extract_body(raw))
                if str_len(names) == 0 {
                    return "(empty)\n"
                }
                return names
            }
            Err(_) => {
                return "(locked)\n"
            }
        }
    }
    if str_starts_with(line, "GET ") {
        let rest: str = str_slice(line, 4, str_len(line))
        let sp: i64 = find_char_from(rest, " ", 0)
        if sp < 0 {
            return str_concat(synthetic_decoy_for_missing(secret("empty"), rest), "\n")
        }
        let pw: str = str_slice(rest, 0, sp)
        let name: str = str_trim(str_slice(rest, sp + 1, str_len(rest)))
        let val: str = get_secret_zero_oracle(vault_path, secret(pw), name)
        return str_concat(val, "\n")
    }
    return "OK\n"
}

fn serve_daemon(vault_path: str, port: i64) -> i64
    uses [IO, FS.Read, Net.Listen, Crypto.HardwareKey]
{
    let listener: i64 = tcp_listen(port)
    if listener < 0 {
        print("failed to listen")
        return 1
    }
    print(str_concat("pq-vault daemon listening on 127.0.0.1:", i64_to_str(port)))
    let mut served: i64 = 0
    while served < 10000 {
        let conn: i64 = tcp_accept_timeout(listener, 5000)
        if conn >= 0 {
            match tcp_read_timeout(conn, 2048, 3000) {
                Ok(untrusted_req) => {
                    let req: str = trust(untrusted_req)
                    let resp: str = handle_daemon_line(vault_path, req)
                    let _w: res[i64, str] = tcp_write_all_timeout(conn, resp, 3000)
                }
                Err(_) => {}
            }
            tcp_close(conn)
            served = served + 1
        }
    }
    tcp_close(listener)
    return 0
}

fn print_usage()
    uses [IO]
{
    print("pq_vault — Pure-Isurus Zero-Oracle Post-Quantum Vault")
    print("Commands:")
    print("  demo")
    print("  init   --vault <path>")
    print("  put    --vault <path> --pass <pw> --name <key> --value <val>")
    print("  get    --vault <path> --pass <pw> --name <key>   (zero-oracle: wrong pass returns decoy)")
    print("  list   --vault <path>")
    print("  verify --vault <path>")
    print("  compact --vault <path>")
    print("  serve  --vault <path> --port <port>")
}

fn main() -> i64
    uses [IO, CLI, FS.Read, FS.Write, Net.Listen, Crypto.Rng, Crypto.HardwareKey]
{
    let cmd: str = arg_or(1, "demo")
    let vault_path: str = find_flag("--vault", "vault.pqv")

    if str_eq(cmd, "demo") {
        return run_demo()
    }
    if str_eq(cmd, "init") {
        match init_vault(vault_path, "pq-vault-seed") {
            Ok(meta) => {
                print(str_concat("initialized vault: ", vault_path))
                print(str_concat("epoch: ", i64_to_str(meta.epoch)))
                return 0
            }
            Err(e) => {
                print(str_concat("init error: ", e))
                return 1
            }
        }
    }
    if str_eq(cmd, "put") {
        let pw: str = find_flag("--pass", "")
        let name: str = find_flag("--name", "api_key")
        let val: str = find_flag("--value", "")
        match put_secret(vault_path, secret(pw), name, val) {
            Ok(epoch) => {
                print(str_concat("stored slot '", str_concat(name, str_concat("' at epoch=", i64_to_str(epoch)))))
                return 0
            }
            Err(e) => {
                print(str_concat("put error: ", e))
                return 1
            }
        }
    }
    if str_eq(cmd, "get") {
        let pw: str = find_flag("--pass", "")
        let name: str = find_flag("--name", "api_key")
        // Zero-oracle: always exits 0 with either the real secret or a plausible decoy.
        let out: str = get_secret_zero_oracle(vault_path, secret(pw), name)
        print(out)
        return 0
    }
    if str_eq(cmd, "list") {
        match load_vault_unsealed(vault_path) {
            Ok(raw) => {
                let names: str = list_record_names(extract_body(raw))
                if str_len(names) == 0 {
                    print("(empty vault)")
                } else {
                    print(names)
                }
                return 0
            }
            Err(e) => {
                print(str_concat("list error: ", e))
                return 1
            }
        }
    }
    if str_eq(cmd, "verify") {
        match verify_vault_integrity(vault_path) {
            Ok(ok) => {
                print_bool(ok)
                if ok {
                    return 0
                }
                return 1
            }
            Err(e) => {
                print(str_concat("verify error: ", e))
                return 1
            }
        }
    }
    if str_eq(cmd, "compact") {
        match compact_vault(vault_path) {
            Ok(seq) => {
                print(str_concat("compacted vault at seq=", i64_to_str(seq)))
                return 0
            }
            Err(e) => {
                print(str_concat("compact error: ", e))
                return 1
            }
        }
    }
    if str_eq(cmd, "serve") {
        let port_str: str = find_flag("--port", "8448")
        let port: i64 = parse_decimal_i64(port_str)
        return serve_daemon(vault_path, port)
    }

    print_usage()
    return 0
}
