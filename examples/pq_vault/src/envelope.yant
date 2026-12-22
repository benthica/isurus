mod envelope

pub struct VaultRecord {
    name: str,
    epoch: i64,
    salt_hex: str,
    nonce_hex: str,
    honey_ct: str,
    tag_hex: str,
}

pub fn hex_nibble(ch: str) -> u8 {
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
    return 0
}

pub fn hex_to_bytes16(hex_s: str) -> bytes[16] {
    let mut out: bytes[16] = bytes_zero()
    let mut i: i64 = 0
    while i < 16 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            let hi: u8 = hex_nibble(str_slice(hex_s, pos, pos + 1))
            let lo: u8 = hex_nibble(str_slice(hex_s, pos + 1, pos + 2))
            let v: u8 = hi * 16 + lo
            out.set(i, v)
        }
        i = i + 1
    }
    return out
}

pub fn hex_to_bytes24(hex_s: str) -> bytes[24] {
    let mut out: bytes[24] = bytes_zero()
    let mut i: i64 = 0
    while i < 24 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            let hi: u8 = hex_nibble(str_slice(hex_s, pos, pos + 1))
            let lo: u8 = hex_nibble(str_slice(hex_s, pos + 1, pos + 2))
            let v: u8 = hi * 16 + lo
            out.set(i, v)
        }
        i = i + 1
    }
    return out
}

pub fn derive_slot_key(passphrase: secret[str], salt_hex: str, slot_name: str, epoch: i64) -> secret[bytes[32]] {
    let salt_input: str = str_concat(str_concat(salt_hex, "|"), str_concat(slot_name, str_concat("|", i64_to_str(epoch))))
    let salt_digest_hex: str = crypto_bytes_to_hex(crypto_blake2b(salt_input))
    let salt: bytes[16] = hex_to_bytes16(str_slice(salt_digest_hex, 0, 32))
    let rounds: u32 = 16
    return crypto_kdf(passphrase, salt, rounds)
}

pub fn nonce_from_seed_hex(seed_hex: str) -> bytes[24] {
    let digest_hex: str = crypto_bytes_to_hex(crypto_blake2b(str_concat("pqvault-nonce|", seed_hex)))
    return hex_to_bytes24(str_slice(digest_hex, 0, 48))
}

pub fn record_tag_material(name: str, epoch: i64, salt_hex: str, nonce_hex: str, honey_ct: str) -> str {
    let p1: str = str_concat(name, "|")
    let p2: str = str_concat(p1, i64_to_str(epoch))
    let p3: str = str_concat(p2, "|")
    let p4: str = str_concat(p3, salt_hex)
    let p5: str = str_concat(p4, "|")
    let p6: str = str_concat(p5, nonce_hex)
    let p7: str = str_concat(p6, "|")
    return str_concat(p7, honey_ct)
}

pub fn decoy_prefix_for(name: str) -> str {
    if str_contains(name, "db") || str_contains(name, "sql") {
        return "postgres://app:pk_"
    }
    if str_contains(name, "jwt") || str_contains(name, "auth") {
        return "eyJhbGciOiJFZERTQSJ9."
    }
    if str_contains(name, "aws") || str_contains(name, "cloud") {
        return "AKIA"
    }
    return "sk_live_"
}

pub fn seal_record(
    slot_key: secret[bytes[32]],
    name: str,
    epoch: i64,
    salt_hex: str,
    nonce_hex: str,
    plaintext: str,
) -> VaultRecord {
    let nonce: bytes[24] = hex_to_bytes24(nonce_hex)
    let hct: str = honey_encrypt(slot_key, nonce, plaintext)
    let mat: str = record_tag_material(name, epoch, salt_hex, nonce_hex, hct)
    let tag_hex: str = str_slice(crypto_bytes_to_hex(crypto_blake2b_keyed(slot_key, mat)), 0, 16)
    return VaultRecord {
        name: name,
        epoch: epoch,
        salt_hex: salt_hex,
        nonce_hex: nonce_hex,
        honey_ct: hct,
        tag_hex: tag_hex,
    }
}

pub fn open_record_zero_oracle(
    slot_key: secret[bytes[32]],
    rec: VaultRecord,
) -> str {
    let nonce: bytes[24] = hex_to_bytes24(rec.nonce_hex)
    let prefix: str = decoy_prefix_for(rec.name)
    return honey_decrypt(slot_key, nonce, rec.honey_ct, prefix)
}

pub fn encode_record_line(rec: VaultRecord) -> str {
    let s1: str = str_concat("vlt1|", rec.name)
    let s2: str = str_concat(s1, "|")
    let s3: str = str_concat(s2, i64_to_str(rec.epoch))
    let s4: str = str_concat(s3, "|")
    let s5: str = str_concat(s4, rec.salt_hex)
    let s6: str = str_concat(s5, "|")
    let s7: str = str_concat(s6, rec.nonce_hex)
    let s8: str = str_concat(s7, "|")
    let s9: str = str_concat(s8, rec.honey_ct)
    let s10: str = str_concat(s9, "|")
    return str_concat(s10, rec.tag_hex)
}

pub fn find_char_from(s: str, ch: str, start: i64) -> i64 {
    let n: i64 = str_len(s)
    let mut i: i64 = start
    while i < n {
        if str_eq(str_slice(s, i, i + 1), ch) {
            return i
        }
        i = i + 1
    }
    return -1
}

pub fn parse_decimal_i64(s: str) -> i64 {
    let n: i64 = str_len(s)
    let mut i: i64 = 0
    let mut acc: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        let mut d: i64 = 0
        if str_eq(ch, "1") { d = 1 }
        if str_eq(ch, "2") { d = 2 }
        if str_eq(ch, "3") { d = 3 }
        if str_eq(ch, "4") { d = 4 }
        if str_eq(ch, "5") { d = 5 }
        if str_eq(ch, "6") { d = 6 }
        if str_eq(ch, "7") { d = 7 }
        if str_eq(ch, "8") { d = 8 }
        if str_eq(ch, "9") { d = 9 }
        acc = acc * 10 + d
        i = i + 1
    }
    return acc
}

pub fn decode_record_line(line: str) -> opt[VaultRecord] {
    if !str_starts_with(line, "vlt1|") {
        return None
    }
    let p0: i64 = 5
    let p1: i64 = find_char_from(line, "|", p0)
    if p1 < 0 { return None }
    let name: str = str_slice(line, p0, p1)

    let p2: i64 = find_char_from(line, "|", p1 + 1)
    if p2 < 0 { return None }
    let epoch: i64 = parse_decimal_i64(str_slice(line, p1 + 1, p2))

    let p3: i64 = find_char_from(line, "|", p2 + 1)
    if p3 < 0 { return None }
    let salt_hex: str = str_slice(line, p2 + 1, p3)

    let p4: i64 = find_char_from(line, "|", p3 + 1)
    if p4 < 0 { return None }
    let nonce_hex: str = str_slice(line, p3 + 1, p4)

    let p5: i64 = find_char_from(line, "|", p4 + 1)
    if p5 < 0 { return None }
    let honey_ct: str = str_slice(line, p4 + 1, p5)

    let tag_hex: str = str_slice(line, p5 + 1, str_len(line))
    return Some(VaultRecord {
        name: name,
        epoch: epoch,
        salt_hex: salt_hex,
        nonce_hex: nonce_hex,
        honey_ct: honey_ct,
        tag_hex: tag_hex,
    })
}

pub fn synthetic_decoy_for_missing(passphrase: secret[str], name: str) -> str {
    let fake_key: secret[bytes[32]] = derive_slot_key(passphrase, "00000000000000000000000000000000", name, 0)
    let nonce: bytes[24] = bytes_zero()
    let prefix: str = decoy_prefix_for(name)
    return honey_decrypt(fake_key, nonce, "00", prefix)
}

pub fn test_zero_oracle_roundtrip_and_decoy() -> bool {
    let salt_hex: str = "0102030405060708090a0b0c0d0e0f10"
    let nonce_hex: str = "a1a2a3a4a5a6a7a8b1b2b3b4b5b6b7b8c1c2c3c4c5c6c7c8"
    let real_key: secret[bytes[32]] = derive_slot_key(secret("correct-horse-battery-staple"), salt_hex, "openai_api_key", 1)
    let wrong_key: secret[bytes[32]] = derive_slot_key(secret("hunter2"), salt_hex, "openai_api_key", 1)
    let secret_val: str = "sk_live_real_9876543210"

    let rec: VaultRecord = seal_record(real_key, "openai_api_key", 1, salt_hex, nonce_hex, secret_val)
    let encoded: str = encode_record_line(rec)
    match decode_record_line(encoded) {
        Some(parsed) => {
            let opened: str = open_record_zero_oracle(real_key, parsed)
            let decoy1: str = open_record_zero_oracle(wrong_key, parsed)
            let decoy2: str = open_record_zero_oracle(wrong_key, parsed)
            return str_eq(opened, secret_val) && !str_eq(decoy1, secret_val) && str_starts_with(decoy1, "sk_live_") && str_eq(decoy1, decoy2)
        }
        None => {
            return false
        }
    }
}

pub fn test_decoy_prefix_plausibility() -> bool {
    return str_starts_with(decoy_prefix_for("prod_db_url"), "postgres://") && str_starts_with(decoy_prefix_for("jwt_signing_key"), "eyJhbGciOiJFZERTQSJ9.") && str_starts_with(decoy_prefix_for("aws_access_key"), "AKIA") && str_starts_with(decoy_prefix_for("stripe_secret"), "sk_live_")
}
