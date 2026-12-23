mod store
import envelope
import ratchet
import kv_wal

// Vault persistence backed by the kv_wal package (append-only WAL + atomic
// snapshot). Slots are HardwareKey-sealed before being stored.
//
// KV keys: __meta__ (sealed header), __index__ (newline-separated slot names),
// rec:<name> (sealed record line). The KV directory is "<vault path>.kv".

pub struct VaultMeta {
    epoch: i64,
    chain_key_hex: str,
    sig_digest_hex: str,
}

pub fn make_header(meta: VaultMeta) -> str {
    let h1: str = str_concat("pqvault1|", i64_to_str(meta.epoch))
    let h2: str = str_concat(h1, "|")
    let h3: str = str_concat(h2, meta.chain_key_hex)
    let h4: str = str_concat(h3, "|")
    return str_concat(h4, meta.sig_digest_hex)
}

pub fn parse_header(line: str) -> opt[VaultMeta] {
    if !str_starts_with(line, "pqvault1|") {
        return None
    }
    let p0: i64 = 9
    let p1: i64 = find_char_from(line, "|", p0)
    if p1 < 0 {
        return None
    }
    let epoch: i64 = parse_decimal_i64(str_slice(line, p0, p1))
    let p2: i64 = find_char_from(line, "|", p1 + 1)
    if p2 < 0 {
        return None
    }
    let chain_key_hex: str = str_slice(line, p1 + 1, p2)
    let sig_digest_hex: str = str_slice(line, p2 + 1, str_len(line))
    return Some(VaultMeta { epoch: epoch, chain_key_hex: chain_key_hex, sig_digest_hex: sig_digest_hex })
}

pub fn compute_snapshot_digest(epoch: i64, chain_key_hex: str, body: str) -> str {
    let mat: str = str_concat(str_concat("pqvault-snap|", i64_to_str(epoch)), str_concat("|", str_concat(chain_key_hex, str_concat("|", body))))
    return crypto_bytes_to_hex(crypto_blake2b(mat))
}

pub fn first_line_end(s: str) -> i64 {
    let idx: i64 = find_char_from(s, "\n", 0)
    if idx < 0 {
        return str_len(s)
    }
    return idx
}

pub fn split_header_body(raw: str) -> opt[VaultMeta] {
    let nl: i64 = first_line_end(raw)
    let head: str = str_trim(str_slice(raw, 0, nl))
    return parse_header(head)
}

pub fn extract_body(raw: str) -> str {
    let nl: i64 = find_char_from(raw, "\n", 0)
    if nl < 0 {
        return ""
    }
    if nl + 1 >= str_len(raw) {
        return ""
    }
    return str_slice(raw, nl + 1, str_len(raw))
}

pub fn upsert_record_line(body: str, name: str, new_line: str) -> str {
    let mut out: str = ""
    let mut pos: i64 = 0
    let total: i64 = str_len(body)
    while pos < total {
        let nl: i64 = find_char_from(body, "\n", pos)
        let mut end: i64 = total
        if nl >= 0 {
            end = nl
        }
        let line: str = str_trim(str_slice(body, pos, end))
        if str_len(line) > 0 {
            let mut skip: bool = false
            match decode_record_line(line) {
                Some(rec) => {
                    if str_eq(rec.name, name) {
                        skip = true
                    }
                }
                None => {
                }
            }
            if !skip {
                out = str_concat(out, str_concat(line, "\n"))
            }
        }
        if nl < 0 {
            pos = total
        } else {
            pos = nl + 1
        }
    }
    return str_concat(out, str_concat(new_line, "\n"))
}

pub fn find_record_by_name(body: str, name: str) -> opt[VaultRecord] {
    let mut pos: i64 = 0
    let total: i64 = str_len(body)
    while pos < total {
        let nl: i64 = find_char_from(body, "\n", pos)
        let mut end: i64 = total
        if nl >= 0 {
            end = nl
        }
        let line: str = str_trim(str_slice(body, pos, end))
        match decode_record_line(line) {
            Some(rec) => {
                if str_eq(rec.name, name) {
                    return Some(rec)
                }
            }
            None => {
            }
        }
        if nl < 0 {
            pos = total
        } else {
            pos = nl + 1
        }
    }
    return None
}

pub fn list_record_names(body: str) -> str {
    let mut out: str = ""
    let mut pos: i64 = 0
    let total: i64 = str_len(body)
    while pos < total {
        let nl: i64 = find_char_from(body, "\n", pos)
        let mut end: i64 = total
        if nl >= 0 {
            end = nl
        }
        let line: str = str_trim(str_slice(body, pos, end))
        match decode_record_line(line) {
            Some(rec) => {
                let entry: str = str_concat(rec.name, str_concat(" (epoch=", str_concat(i64_to_str(rec.epoch), ")\n")))
                out = str_concat(out, entry)
            }
            None => {
            }
        }
        if nl < 0 {
            pos = total
        } else {
            pos = nl + 1
        }
    }
    return out
}

pub fn vault_kv_dir(path: str) -> str {
    return str_concat(path, ".kv")
}

pub fn rec_key(name: str) -> str {
    return str_concat("rec:", name)
}

pub fn index_has(index: str, name: str) -> bool {
    let mut pos: i64 = 0
    let total: i64 = str_len(index)
    while pos < total {
        let nl: i64 = find_char_from(index, "\n", pos)
        let mut end: i64 = total
        if nl >= 0 {
            end = nl
        }
        if str_eq(str_slice(index, pos, end), name) {
            return true
        }
        if nl < 0 {
            pos = total
        } else {
            pos = nl + 1
        }
    }
    return false
}

pub fn index_add(index: str, name: str) -> str {
    if index_has(index, name) {
        return index
    }
    if str_len(index) == 0 {
        return name
    }
    return str_concat(index, str_concat("\n", name))
}

pub fn index_body(st: KvStore, index: str) -> str
    uses [Crypto.HardwareKey]
{
    let mut body: str = ""
    let mut pos: i64 = 0
    let total: i64 = str_len(index)
    while pos < total {
        let nl: i64 = find_char_from(index, "\n", pos)
        let mut end: i64 = total
        if nl >= 0 {
            end = nl
        }
        let name: str = str_slice(index, pos, end)
        if str_len(name) > 0 {
            match kv_get(st, rec_key(name)) {
                Some(sealed_rec) => {
                    match hwkey_unseal(sealed_rec) {
                        Ok(rec_line) => body = str_concat(body, str_concat(rec_line, "\n")),
                        Err(e) => return str_concat("!unseal-error:", e),
                    }
                }
                None => {
                }
            }
        }
        if nl < 0 {
            pos = total
        } else {
            pos = nl + 1
        }
    }
    return body
}

pub fn load_vault_unsealed(path: str) -> res[str, str]
    uses [FS.Read, Crypto.HardwareKey]
{
    let st: KvStore = kv_open(vault_kv_dir(path))?
    let mut sealed_meta: str = ""
    match kv_get(st, "__meta__") {
        Some(v) => sealed_meta = v,
        None => return Err("vault not initialized"),
    }
    let header: str = hwkey_unseal(sealed_meta)?
    let index: str = match kv_get(st, "__index__") { Some(v) => v, None => "" }
    let body: str = index_body(st, index)
    if str_starts_with(body, "!unseal-error:") {
        return Err(body)
    }
    return Ok(str_concat(header, str_concat("\n", body)))
}

pub fn init_vault(path: str, seed: str) -> res[VaultMeta, str]
    uses [FS.Read, FS.Write, Crypto.HardwareKey, Crypto.Rng]
{
    let nonce_u64: u64 = csprng_u64()
    let seeded: str = str_concat(seed, str_concat("|", i64_to_str(u64_to_i64(nonce_u64))))
    let rt: VaultRatchet = ratchet_init(seeded)
    let body: str = ""
    let snap: str = compute_snapshot_digest(rt.epoch, rt.chain_key_hex, body)
    let meta: VaultMeta = VaultMeta { epoch: rt.epoch, chain_key_hex: rt.chain_key_hex, sig_digest_hex: snap }
    let sealed_meta: str = hwkey_seal(make_header(meta))?
    let st: KvStore = kv_init(vault_kv_dir(path))?
    let st1: KvStore = kv_put(st, "__meta__", sealed_meta)?
    let _st2: KvStore = kv_put(st1, "__index__", "")?
    return Ok(meta)
}

pub fn put_secret(path: str, passphrase: secret[str], name: str, value: str) -> res[i64, str]
    uses [FS.Read, FS.Write, Crypto.HardwareKey, Crypto.Rng]
{
    let raw: str = load_vault_unsealed(path)?
    let mut old_meta: VaultMeta = VaultMeta { epoch: 0, chain_key_hex: "", sig_digest_hex: "" }
    match split_header_body(raw) {
        Some(m) => old_meta = m,
        None => return Err("invalid vault header"),
    }
    let old_rt: VaultRatchet = VaultRatchet { epoch: old_meta.epoch, chain_key_hex: old_meta.chain_key_hex }
    let next_rt: VaultRatchet = ratchet_advance(old_rt, name)
    let rand_salt_seed: str = str_concat(next_rt.chain_key_hex, str_concat("|", i64_to_str(u64_to_i64(csprng_u64()))))
    let salt_hex: str = str_slice(crypto_bytes_to_hex(crypto_blake2b(rand_salt_seed)), 0, 32)
    let rand_nonce_seed: str = str_concat(salt_hex, str_concat("|", i64_to_str(u64_to_i64(csprng_u64()))))
    let nonce_hex: str = str_slice(crypto_bytes_to_hex(crypto_blake2b(rand_nonce_seed)), 0, 48)
    let slot_key: secret[bytes[32]] = derive_slot_key(passphrase, salt_hex, name, next_rt.epoch)
    let rec: VaultRecord = seal_record(slot_key, name, next_rt.epoch, salt_hex, nonce_hex, value)
    let sealed_rec: str = hwkey_seal(encode_record_line(rec))?
    let signer: MlDsa65KeyPair = crypto_mldsa65_keygen()
    let new_body: str = upsert_record_line(extract_body(raw), name, encode_record_line(rec))
    let snap: str = compute_snapshot_digest(next_rt.epoch, next_rt.chain_key_hex, new_body)
    let sig: bytes[3309] = crypto_mldsa65_sign(signer.private_key, snap)?
    if !crypto_mldsa65_verify(signer.public_key, snap, sig) {
        return Err("ml-dsa-65 self-verify failed")
    }
    let new_meta: VaultMeta = VaultMeta { epoch: next_rt.epoch, chain_key_hex: next_rt.chain_key_hex, sig_digest_hex: snap }
    let sealed_meta: str = hwkey_seal(make_header(new_meta))?
    let st: KvStore = kv_open(vault_kv_dir(path))?
    let index: str = match kv_get(st, "__index__") { Some(v) => v, None => "" }
    let st1: KvStore = kv_put(st, rec_key(name), sealed_rec)?
    let st2: KvStore = kv_put(st1, "__index__", index_add(index, name))?
    let _st3: KvStore = kv_put(st2, "__meta__", sealed_meta)?
    return Ok(next_rt.epoch)
}

pub fn get_secret_zero_oracle(path: str, passphrase: secret[str], name: str) -> str
    uses [FS.Read, Crypto.HardwareKey]
{
    match load_vault_unsealed(path) {
        Ok(raw) => {
            let body: str = extract_body(raw)
            match find_record_by_name(body, name) {
                Some(rec) => {
                    let slot_key: secret[bytes[32]] = derive_slot_key(passphrase, rec.salt_hex, rec.name, rec.epoch)
                    return open_record_zero_oracle(slot_key, rec)
                }
                None => return synthetic_decoy_for_missing(passphrase, name),
            }
        }
        Err(_) => return synthetic_decoy_for_missing(passphrase, name),
    }
}

pub fn compact_vault(path: str) -> res[i64, str]
    uses [FS.Read, FS.Write]
{
    let st: KvStore = kv_open(vault_kv_dir(path))?
    let compacted: KvStore = kv_compact(st)?
    return Ok(kv_seq(compacted))
}

pub fn verify_vault_integrity(path: str) -> res[bool, str]
    uses [FS.Read, Crypto.HardwareKey]
{
    match load_vault_unsealed(path) {
        Ok(raw) => {
            match split_header_body(raw) {
                Some(meta) => {
                    let body: str = extract_body(raw)
                    let expected: str = compute_snapshot_digest(meta.epoch, meta.chain_key_hex, body)
                    if !ct_eq(meta.sig_digest_hex, expected) {
                        return Ok(false)
                    }
                    match kv_open(vault_kv_dir(path)) {
                        Ok(st) => return Ok(kv_verify(st)),
                        Err(_) => return Ok(false),
                    }
                }
                None => return Err("invalid vault header"),
            }
        }
        Err(e) => return Err(e),
    }
}
