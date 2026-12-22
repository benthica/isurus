mod ratchet

pub struct VaultRatchet {
    epoch: i64,
    chain_key_hex: str,
}

pub fn clamp_epoch(e: i64) -> i64
    post (out) => out >= 0 && out <= 1000000
{
    if e < 0 {
        return 0
    }
    if e > 1000000 {
        return 1000000
    }
    return e
}

pub fn ratchet_init(vault_seed: str) -> VaultRatchet {
    let seed_input: str = str_concat("pqvault-rt-init|", vault_seed)
    let digest: bytes[32] = crypto_blake2b(seed_input)
    let key_hex: str = crypto_bytes_to_hex(digest)
    return VaultRatchet {
        epoch: 0,
        chain_key_hex: key_hex,
    }
}

pub fn ratchet_advance(st: VaultRatchet, slot_name: str) -> VaultRatchet {
    let next_epoch: i64 = clamp_epoch(st.epoch + 1)
    let p1: str = str_concat(st.chain_key_hex, "|")
    let p2: str = str_concat(p1, i64_to_str(next_epoch))
    let p3: str = str_concat(p2, "|")
    let material: str = str_concat(p3, slot_name)
    let next_key_hex: str = crypto_bytes_to_hex(crypto_blake2b(material))
    return VaultRatchet {
        epoch: next_epoch,
        chain_key_hex: next_key_hex,
    }
}

pub fn ratchet_slot_tag(st: VaultRatchet, slot_name: str) -> str {
    let p1: str = str_concat(st.chain_key_hex, "|")
    let p2: str = str_concat(p1, i64_to_str(st.epoch))
    let p3: str = str_concat(p2, "|")
    let material: str = str_concat(p3, slot_name)
    let full_hex: str = crypto_bytes_to_hex(crypto_blake2b(material))
    return str_slice(full_hex, 0, 8)
}

pub fn test_clamp_epoch() -> bool {
    return clamp_epoch(-5) == 0 && clamp_epoch(0) == 0 && clamp_epoch(7) == 7 && clamp_epoch(1000000) == 1000000 && clamp_epoch(2000000) == 1000000
}

pub fn test_ratchet_mutates_every_epoch() -> bool {
    let r0: VaultRatchet = ratchet_init("vault-alpha")
    let r1: VaultRatchet = ratchet_advance(r0, "api_key")
    let r2: VaultRatchet = ratchet_advance(r1, "api_key")
    let t1: str = ratchet_slot_tag(r1, "api_key")
    let t2: str = ratchet_slot_tag(r2, "api_key")
    return r0.epoch == 0 && r1.epoch == 1 && r2.epoch == 2 && !str_eq(r0.chain_key_hex, r1.chain_key_hex) && !str_eq(r1.chain_key_hex, r2.chain_key_hex) && str_len(t1) == 8 && !str_eq(t1, t2)
}
