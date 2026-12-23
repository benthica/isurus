mod kv_wal

// kv_wal: crash-safe append-only WAL + embedded KV store with a BLAKE2b-256
// Merkle log.
//
// Layout at <dir>:
//   wal.log      append-only records: R|seq|op|klen|key|vlen|value|prev|leaf
//   snapshot.kv  compacted state + Merkle commitment (atomic temp+rename)
//
// prev chains each record to the previous leaf (genesis = 64 zero hex chars)
// and leaf = BLAKE2b-256("W|" + payload). Keys and values are length-prefixed,
// so they may contain '|' and newlines.
//
// Durability: WAL appends use fs_append (write + fsync); snapshots use
// fs_write_atomic (temp + fsync + atomic rename) followed by an atomic WAL
// reset. A torn trailing record is ignored on open and repaired by the next
// mutation; a sequence gap or hash-chain mismatch is an error.

pub struct WalRecord {
    seq: i64,
    op: str,
    key: str,
    value: str,
    prev_hex: str,
    leaf_hex: str,
    end_pos: i64,
}

pub struct KvStore {
    dir: str,
    wal_path: str,
    snap_path: str,
    base_seq: i64,
    base_root: str,
    seq: i64,
    last_leaf: str,
    leaves_nl: str,
    keys_nl: str,
    entries: map[str, str],
    torn_tail: bool,
    wal_valid_len: i64,
}

pub struct Snapshot {
    seq: i64,
    root_hex: str,
    entries: map[str, str],
    keys_nl: str,
}

pub struct SnapOut {
    body: str,
    keys_nl: str,
}

// Plain result wrappers: returning opt[struct-with-RC-fields] can drop the
// fields before the caller sees them, so parse functions use these instead.
pub struct WalDecoded {
    ok: bool,
    rec: WalRecord,
}

pub struct SnapDecoded {
    ok: bool,
    snap: Snapshot,
}

pub fn kv_zero_hash() -> str {
    return "0000000000000000000000000000000000000000000000000000000000000000"
}

pub fn kv_find_char(s: str, ch: str, start: i64) -> i64 {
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

pub fn kv_parse_i64(s: str) -> i64 {
    let n: i64 = str_len(s)
    let mut i: i64 = 0
    let mut acc: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        let mut d: i64 = 0
        if str_eq(ch, "1") {
            d = 1
        }
        if str_eq(ch, "2") {
            d = 2
        }
        if str_eq(ch, "3") {
            d = 3
        }
        if str_eq(ch, "4") {
            d = 4
        }
        if str_eq(ch, "5") {
            d = 5
        }
        if str_eq(ch, "6") {
            d = 6
        }
        if str_eq(ch, "7") {
            d = 7
        }
        if str_eq(ch, "8") {
            d = 8
        }
        if str_eq(ch, "9") {
            d = 9
        }
        acc = acc * 10 + d
        i = i + 1
    }
    return acc
}

pub fn kv_nl_append(list: str, item: str) -> str {
    if str_len(list) == 0 {
        return item
    }
    return str_concat(list, str_concat("\n", item))
}

pub fn kv_count_lines(s: str) -> i64 {
    if str_len(s) == 0 {
        return 0
    }
    let mut count: i64 = 1
    let mut pos: i64 = 0
    while pos < str_len(s) {
        let nl: i64 = kv_find_char(s, "\n", pos)
        if nl < 0 {
            return count
        }
        count = count + 1
        pos = nl + 1
    }
    return count
}

pub fn kv_line_at(s: str, idx: i64) -> str {
    let mut i: i64 = 0
    let mut pos: i64 = 0
    while i < idx {
        let nl: i64 = kv_find_char(s, "\n", pos)
        if nl < 0 {
            return ""
        }
        pos = nl + 1
        i = i + 1
    }
    let end: i64 = kv_find_char(s, "\n", pos)
    if end < 0 {
        return str_slice(s, pos, str_len(s))
    }
    return str_slice(s, pos, end)
}

pub fn kv_field_at(s: str, idx: i64) -> str {
    let mut i: i64 = 0
    let mut pos: i64 = 0
    while i < idx {
        let p: i64 = kv_find_char(s, "|", pos)
        if p < 0 {
            return ""
        }
        pos = p + 1
        i = i + 1
    }
    let e: i64 = kv_find_char(s, "|", pos)
    if e < 0 {
        return str_slice(s, pos, str_len(s))
    }
    return str_slice(s, pos, e)
}

// --- Merkle log: leaves are newline-separated hex strings -------------------

pub fn kv_hash_hex(data: str) -> str {
    return crypto_bytes_to_hex(crypto_blake2b(data))
}

pub fn kv_merkle_leaf(data: str) -> str {
    return kv_hash_hex(str_concat("L|", data))
}

pub fn kv_merkle_parent(left: str, right: str) -> str {
    return kv_hash_hex(str_concat(str_concat("N|", left), right))
}

pub fn kv_merkle_root(leaves_nl: str) -> str {
    if str_len(leaves_nl) == 0 {
        return kv_zero_hash()
    }
    let mut level: str = leaves_nl
    let mut n: i64 = kv_count_lines(level)
    while n > 1 {
        let mut next: str = ""
        let mut i: i64 = 0
        while i < n {
            let left: str = kv_line_at(level, i)
            let mut right: str = left
            if i + 1 < n {
                right = kv_line_at(level, i + 1)
            }
            next = kv_nl_append(next, kv_merkle_parent(left, right))
            i = i + 2
        }
        level = next
        n = kv_count_lines(level)
    }
    return level
}

pub fn kv_merkle_proof(leaves_nl: str, index: i64) -> opt[str] {
    let n0: i64 = kv_count_lines(leaves_nl)
    if index < 0 || index >= n0 {
        return None
    }
    let mut proof: str = str_concat(str_concat("M|", i64_to_str(n0)), str_concat("|", i64_to_str(index)))
    let mut level: str = leaves_nl
    let mut n: i64 = n0
    let mut idx: i64 = index
    while n > 1 {
        let mut sib: str = ""
        if idx % 2 == 0 {
            if idx + 1 < n {
                sib = kv_line_at(level, idx + 1)
            } else {
                sib = kv_line_at(level, idx)
            }
        } else {
            sib = kv_line_at(level, idx - 1)
        }
        proof = kv_nl_append(proof, sib)
        let mut next: str = ""
        let mut i: i64 = 0
        while i < n {
            let left: str = kv_line_at(level, i)
            let mut right: str = left
            if i + 1 < n {
                right = kv_line_at(level, i + 1)
            }
            next = kv_nl_append(next, kv_merkle_parent(left, right))
            i = i + 2
        }
        level = next
        n = kv_count_lines(level)
        idx = idx / 2
    }
    return Some(proof)
}

pub fn kv_merkle_verify(leaf: str, proof: str, root: str) -> bool {
    let header: str = kv_line_at(proof, 0)
    if !str_starts_with(header, "M|") {
        return false
    }
    let n0: i64 = kv_parse_i64(kv_field_at(header, 1))
    let index: i64 = kv_parse_i64(kv_field_at(header, 2))
    if index < 0 || index >= n0 {
        return false
    }
    let mut n: i64 = n0
    let mut idx: i64 = index
    let mut acc: str = leaf
    let mut pos: i64 = 1
    let mut used: i64 = 0
    let levels: i64 = kv_count_lines(proof) - 1
    while n > 1 {
        if used >= levels {
            return false
        }
        let sib: str = kv_line_at(proof, pos)
        if idx % 2 == 0 {
            acc = kv_merkle_parent(acc, sib)
        } else {
            acc = kv_merkle_parent(sib, acc)
        }
        let next_n: i64 = n + 1
        n = next_n / 2
        idx = idx / 2
        pos = pos + 1
        used = used + 1
    }
    return str_eq(acc, root)
}

// --- WAL records ------------------------------------------------------------

pub fn kv_record_payload(r: WalRecord) -> str {
    let mut p: str = "R|"
    p = str_concat(p, i64_to_str(r.seq))
    p = str_concat(p, "|")
    p = str_concat(p, r.op)
    p = str_concat(p, "|")
    p = str_concat(p, i64_to_str(str_len(r.key)))
    p = str_concat(p, "|")
    p = str_concat(p, r.key)
    p = str_concat(p, "|")
    p = str_concat(p, i64_to_str(str_len(r.value)))
    p = str_concat(p, "|")
    p = str_concat(p, r.value)
    p = str_concat(p, "|")
    p = str_concat(p, r.prev_hex)
    return p
}

pub fn kv_make_record(seq: i64, op: str, key: str, value: str, prev_hex: str) -> WalRecord {
    let base: WalRecord = WalRecord { seq: seq, op: op, key: key, value: value, prev_hex: prev_hex, leaf_hex: "", end_pos: 0 }
    let leaf: str = kv_hash_hex(str_concat("W|", kv_record_payload(base)))
    return WalRecord { seq: seq, op: op, key: key, value: value, prev_hex: prev_hex, leaf_hex: leaf, end_pos: 0 }
}

pub fn kv_encode_record(r: WalRecord) -> str {
    return str_concat(str_concat(kv_record_payload(r), "|"), r.leaf_hex)
}

pub fn kv_bad_record() -> WalDecoded {
    return WalDecoded { ok: false, rec: WalRecord { seq: 0, op: "", key: "", value: "", prev_hex: "", leaf_hex: "", end_pos: 0 } }
}

pub fn kv_decode_record(raw: str, start: i64) -> WalDecoded {
    let total: i64 = str_len(raw)
    if start < 0 || start + 2 > total {
        return kv_bad_record()
    }
    if !str_eq(str_slice(raw, start, start + 2), "R|") {
        return kv_bad_record()
    }
    let mut pos: i64 = start + 2
    let seq_end: i64 = kv_find_char(raw, "|", pos)
    if seq_end < 0 || seq_end - pos > 18 {
        return kv_bad_record()
    }
    let seq: i64 = kv_parse_i64(str_slice(raw, pos, seq_end))
    pos = seq_end + 1
    if pos + 1 > total {
        return kv_bad_record()
    }
    let op: str = str_slice(raw, pos, pos + 1)
    pos = pos + 1
    if pos >= total || !str_eq(str_slice(raw, pos, pos + 1), "|") {
        return kv_bad_record()
    }
    pos = pos + 1
    let klen_end: i64 = kv_find_char(raw, "|", pos)
    if klen_end < 0 || klen_end - pos > 18 {
        return kv_bad_record()
    }
    let klen: i64 = kv_parse_i64(str_slice(raw, pos, klen_end))
    pos = klen_end + 1
    if klen < 0 || klen > total - pos {
        return kv_bad_record()
    }
    let key: str = str_slice(raw, pos, pos + klen)
    pos = pos + klen
    if pos >= total || !str_eq(str_slice(raw, pos, pos + 1), "|") {
        return kv_bad_record()
    }
    pos = pos + 1
    let vlen_end: i64 = kv_find_char(raw, "|", pos)
    if vlen_end < 0 || vlen_end - pos > 18 {
        return kv_bad_record()
    }
    let vlen: i64 = kv_parse_i64(str_slice(raw, pos, vlen_end))
    pos = vlen_end + 1
    if vlen < 0 || vlen > total - pos {
        return kv_bad_record()
    }
    let value: str = str_slice(raw, pos, pos + vlen)
    pos = pos + vlen
    if pos >= total || !str_eq(str_slice(raw, pos, pos + 1), "|") {
        return kv_bad_record()
    }
    pos = pos + 1
    if pos + 64 > total {
        return kv_bad_record()
    }
    let prev_hex: str = str_slice(raw, pos, pos + 64)
    pos = pos + 64
    if pos >= total || !str_eq(str_slice(raw, pos, pos + 1), "|") {
        return kv_bad_record()
    }
    pos = pos + 1
    if pos + 64 > total {
        return kv_bad_record()
    }
    let leaf_hex: str = str_slice(raw, pos, pos + 64)
    pos = pos + 64
    let base: WalRecord = WalRecord { seq: seq, op: op, key: key, value: value, prev_hex: prev_hex, leaf_hex: "", end_pos: 0 }
    if !str_eq(leaf_hex, kv_hash_hex(str_concat("W|", kv_record_payload(base)))) {
        return kv_bad_record()
    }
    return WalDecoded { ok: true, rec: WalRecord { seq: seq, op: op, key: key, value: value, prev_hex: prev_hex, leaf_hex: leaf_hex, end_pos: pos } }
}

pub fn kv_has_later_record(raw: str, from: i64) -> bool {
    let mut p: i64 = from
    while p < str_len(raw) {
        let hit: i64 = kv_find_char(raw, "R", p)
        if hit < 0 {
            return false
        }
        let dec: WalDecoded = kv_decode_record(raw, hit)
        if dec.ok {
            return true
        }
        p = hit + 1
    }
    return false
}

// --- Snapshot and key index (length-prefixed, arbitrary bytes) ---------------

pub fn kv_keys_append(keys: str, key: str) -> str {
    return str_concat(keys, str_concat(str_concat("K|", i64_to_str(str_len(key))), str_concat("|", key)))
}

pub fn kv_keys_has(keys: str, key: str) -> bool {
    let total: i64 = str_len(keys)
    let mut pos: i64 = 0
    while pos < total {
        let p1: i64 = kv_find_char(keys, "|", pos)
        if p1 < 0 {
            return false
        }
        let klen_end: i64 = kv_find_char(keys, "|", p1 + 1)
        if klen_end < 0 {
            return false
        }
        let klen: i64 = kv_parse_i64(str_slice(keys, p1 + 1, klen_end))
        let avail: i64 = total - klen_end - 1
        if klen < 0 || klen > avail {
            return false
        }
        let k: str = str_slice(keys, klen_end + 1, klen_end + 1 + klen)
        if str_eq(k, key) {
            return true
        }
        pos = klen_end + 1 + klen
    }
    return false
}

pub fn kv_encode_entry(key: str, value: str) -> str {
    let mut e: str = "K|"
    e = str_concat(e, i64_to_str(str_len(key)))
    e = str_concat(e, "|")
    e = str_concat(e, key)
    e = str_concat(e, "|")
    e = str_concat(e, i64_to_str(str_len(value)))
    e = str_concat(e, "|")
    e = str_concat(e, value)
    return e
}

pub fn kv_build_snapshot(keys: str, entries: map[str, str]) -> SnapOut {
    let mut body: str = ""
    let mut kept: str = ""
    let total: i64 = str_len(keys)
    let mut pos: i64 = 0
    while pos < total {
        let p1: i64 = kv_find_char(keys, "|", pos)
        if p1 < 0 {
            pos = total
        } else {
            let klen_end: i64 = kv_find_char(keys, "|", p1 + 1)
            if klen_end < 0 {
                pos = total
            } else {
                let klen: i64 = kv_parse_i64(str_slice(keys, p1 + 1, klen_end))
                let avail: i64 = total - klen_end - 1
                if klen < 0 || klen > avail {
                    pos = total
                } else {
                    let key: str = str_slice(keys, klen_end + 1, klen_end + 1 + klen)
                    pos = klen_end + 1 + klen
                    match entries.get(key) {
                        Some(v) => {
                            if !kv_keys_has(kept, key) {
                                body = str_concat(body, kv_encode_entry(key, v))
                                kept = kv_keys_append(kept, key)
                            }
                        }
                        None => {
                        }
                    }
                }
            }
        }
    }
    return SnapOut { body: body, keys_nl: kept }
}

pub fn kv_bad_snapshot() -> SnapDecoded {
    return SnapDecoded { ok: false, snap: Snapshot { seq: 0, root_hex: "", entries: map[str, str](), keys_nl: "" } }
}

pub fn kv_parse_snapshot(raw: str) -> SnapDecoded {
    let nl: i64 = kv_find_char(raw, "\n", 0)
    let mut header: str = raw
    let mut body: str = ""
    if nl >= 0 {
        header = str_slice(raw, 0, nl)
        body = str_slice(raw, nl + 1, str_len(raw))
    }
    if !str_eq(kv_field_at(header, 0), "KVWAL1") {
        return kv_bad_snapshot()
    }
    let seq: i64 = kv_parse_i64(kv_field_at(header, 1))
    let root: str = kv_field_at(header, 2)
    let count: i64 = kv_parse_i64(kv_field_at(header, 3))
    let body_len: i64 = kv_parse_i64(kv_field_at(header, 4))
    let body_hash: str = kv_field_at(header, 5)
    if body_len != str_len(body) {
        return kv_bad_snapshot()
    }
    if !str_eq(body_hash, kv_hash_hex(str_concat("B|", body))) {
        return kv_bad_snapshot()
    }
    let mut entries: map[str, str] = map[str, str]()
    let mut keys: str = ""
    let mut pos: i64 = 0
    while pos < body_len {
        let p1: i64 = kv_find_char(body, "|", pos)
        if p1 < 0 {
            return kv_bad_snapshot()
        }
        let klen_end: i64 = kv_find_char(body, "|", p1 + 1)
        if klen_end < 0 {
            return kv_bad_snapshot()
        }
        let klen: i64 = kv_parse_i64(str_slice(body, p1 + 1, klen_end))
        let kavail: i64 = body_len - klen_end - 1
        if klen < 0 || klen > kavail {
            return kv_bad_snapshot()
        }
        let key: str = str_slice(body, klen_end + 1, klen_end + 1 + klen)
        let vstart: i64 = klen_end + 1 + klen
        if vstart >= body_len || !str_eq(str_slice(body, vstart, vstart + 1), "|") {
            return kv_bad_snapshot()
        }
        let vlen_end: i64 = kv_find_char(body, "|", vstart + 1)
        if vlen_end < 0 {
            return kv_bad_snapshot()
        }
        let vlen: i64 = kv_parse_i64(str_slice(body, vstart + 1, vlen_end))
        let vavail: i64 = body_len - vlen_end - 1
        if vlen < 0 || vlen > vavail {
            return kv_bad_snapshot()
        }
        let value: str = str_slice(body, vlen_end + 1, vlen_end + 1 + vlen)
        entries.set(key, value)
        keys = kv_keys_append(keys, key)
        pos = vlen_end + 1 + vlen
    }
    if entries.len() != count {
        return kv_bad_snapshot()
    }
    return SnapDecoded { ok: true, snap: Snapshot { seq: seq, root_hex: root, entries: entries, keys_nl: keys } }
}

// --- Store API --------------------------------------------------------------

pub fn kv_epoch_leaves(s: KvStore) -> str {
    if s.base_seq == 0 {
        return s.leaves_nl
    }
    if str_len(s.leaves_nl) == 0 {
        return s.base_root
    }
    return str_concat(str_concat(s.base_root, "\n"), s.leaves_nl)
}

pub fn kv_root(s: KvStore) -> str {
    return kv_merkle_root(kv_epoch_leaves(s))
}

pub fn kv_init(dir: str) -> res[KvStore, str]
    uses [FS.Read, FS.Write]
{
    match fs_mkdir(dir) {
        Ok(_) => return kv_open(dir),
        Err(e) => return Err(e),
    }
}

pub fn kv_open(dir: str) -> res[KvStore, str]
    uses [FS.Read]
{
    let wal_path: str = path_join(dir, "wal.log")
    let snap_path: str = path_join(dir, "snapshot.kv")
    let mut base_seq: i64 = 0
    let mut base_root: str = kv_zero_hash()
    let mut seq: i64 = 0
    let mut last_leaf: str = kv_zero_hash()
    let mut entries: map[str, str] = map[str, str]()
    let mut keys_nl: str = ""
    if fs_exists(snap_path) {
        match fs_read(snap_path) {
            Ok(raw) => {
                let sd: SnapDecoded = kv_parse_snapshot(raw)
                if sd.ok {
                    let snap: Snapshot = sd.snap
                    base_seq = snap.seq
                    base_root = snap.root_hex
                    seq = snap.seq
                    // copy: base_root and last_leaf must not alias one refcount
                    last_leaf = str_concat(snap.root_hex, "")
                    entries = snap.entries
                    keys_nl = snap.keys_nl
                } else {
                    return Err("kv_open: corrupt snapshot")
                }
            }
            Err(e) => return Err(e),
        }
    }
    let mut leaves_nl: str = ""
    let mut torn: bool = false
    let mut wal_valid: i64 = 0
    if fs_exists(wal_path) {
        match fs_read(wal_path) {
            Ok(raw) => {
                let total: i64 = str_len(raw)
                let mut pos: i64 = 0
                while pos < total {
                    let dec: WalDecoded = kv_decode_record(raw, pos)
                    if dec.ok {
                        let rec: WalRecord = dec.rec
                        pos = rec.end_pos
                        wal_valid = pos
                        if rec.seq > base_seq {
                            if rec.seq != seq + 1 {
                                return Err("kv_open: WAL sequence gap")
                            }
                            if !str_eq(rec.prev_hex, last_leaf) {
                                return Err("kv_open: WAL hash-chain mismatch")
                            }
                            if str_eq(rec.op, "P") {
                                entries.set(rec.key, rec.value)
                            } else if str_eq(rec.op, "D") {
                                let _removed: opt[str] = entries.remove(rec.key)
                            } else {
                                return Err("kv_open: unknown WAL op")
                            }
                            if !kv_keys_has(keys_nl, rec.key) {
                                keys_nl = kv_keys_append(keys_nl, rec.key)
                            }
                            leaves_nl = kv_nl_append(leaves_nl, rec.leaf_hex)
                            seq = rec.seq
                            last_leaf = rec.leaf_hex
                        }
                    } else {
                        if kv_has_later_record(raw, pos + 1) {
                            return Err("kv_open: corrupt WAL record before valid data")
                        }
                        torn = true
                        pos = total
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
    return Ok(KvStore { dir: dir, wal_path: wal_path, snap_path: snap_path, base_seq: base_seq, base_root: base_root, seq: seq, last_leaf: last_leaf, leaves_nl: leaves_nl, keys_nl: keys_nl, entries: entries, torn_tail: torn, wal_valid_len: wal_valid })
}

pub fn kv_get(s: KvStore, key: str) -> opt[str] {
    return s.entries.get(key)
}

pub fn kv_has(s: KvStore, key: str) -> bool {
    return s.entries.has(key)
}

pub fn kv_len(s: KvStore) -> i64 {
    return s.entries.len()
}

pub fn kv_seq(s: KvStore) -> i64 {
    return s.seq
}

pub fn kv_last_leaf(s: KvStore) -> str {
    return s.last_leaf
}

pub fn kv_torn_tail(s: KvStore) -> bool {
    return s.torn_tail
}

pub fn kv_repair(s: KvStore) -> res[KvStore, str]
    uses [FS.Read, FS.Write]
{
    if !s.torn_tail {
        return Ok(s)
    }
    let raw: str = fs_read(s.wal_path)?
    let prefix: str = str_slice(raw, 0, s.wal_valid_len)
    let _n: i64 = fs_write_atomic(s.wal_path, prefix)?
    return Ok(KvStore { dir: s.dir, wal_path: s.wal_path, snap_path: s.snap_path, base_seq: s.base_seq, base_root: s.base_root, seq: s.seq, last_leaf: s.last_leaf, leaves_nl: s.leaves_nl, keys_nl: s.keys_nl, entries: s.entries, torn_tail: false, wal_valid_len: s.wal_valid_len })
}

pub fn kv_put(s: KvStore, key: str, value: str) -> res[KvStore, str]
    uses [FS.Read, FS.Write]
{
    let src: KvStore = kv_repair(s)?
    let rec: WalRecord = kv_make_record(src.seq + 1, "P", key, value, src.last_leaf)
    match fs_append(src.wal_path, kv_encode_record(rec)) {
        Ok(_) => {
            let mut ents: map[str, str] = src.entries
            let existed: bool = ents.has(key)
            ents.set(key, value)
            let mut ks: str = src.keys_nl
            if !existed && !kv_keys_has(ks, key) {
                ks = kv_keys_append(ks, key)
            }
            return Ok(KvStore { dir: src.dir, wal_path: src.wal_path, snap_path: src.snap_path, base_seq: src.base_seq, base_root: src.base_root, seq: rec.seq, last_leaf: rec.leaf_hex, leaves_nl: kv_nl_append(src.leaves_nl, rec.leaf_hex), keys_nl: ks, entries: ents, torn_tail: false, wal_valid_len: 0 })
        }
        Err(e) => return Err(e),
    }
}

pub fn kv_del(s: KvStore, key: str) -> res[KvStore, str]
    uses [FS.Read, FS.Write]
{
    if !s.entries.has(key) {
        return Ok(s)
    }
    let src: KvStore = kv_repair(s)?
    let rec: WalRecord = kv_make_record(src.seq + 1, "D", key, "", src.last_leaf)
    match fs_append(src.wal_path, kv_encode_record(rec)) {
        Ok(_) => {
            let mut ents: map[str, str] = src.entries
            let _removed: opt[str] = ents.remove(key)
            return Ok(KvStore { dir: src.dir, wal_path: src.wal_path, snap_path: src.snap_path, base_seq: src.base_seq, base_root: src.base_root, seq: rec.seq, last_leaf: rec.leaf_hex, leaves_nl: kv_nl_append(src.leaves_nl, rec.leaf_hex), keys_nl: src.keys_nl, entries: ents, torn_tail: false, wal_valid_len: 0 })
        }
        Err(e) => return Err(e),
    }
}

pub fn kv_compact(s: KvStore) -> res[KvStore, str]
    uses [FS.Read, FS.Write]
{
    let root: str = kv_root(s)
    let built: SnapOut = kv_build_snapshot(s.keys_nl, s.entries)
    let mut header: str = "KVWAL1|"
    header = str_concat(header, i64_to_str(s.seq))
    header = str_concat(header, "|")
    header = str_concat(header, root)
    header = str_concat(header, "|")
    header = str_concat(header, i64_to_str(s.entries.len()))
    header = str_concat(header, "|")
    header = str_concat(header, i64_to_str(str_len(built.body)))
    header = str_concat(header, "|")
    header = str_concat(header, kv_hash_hex(str_concat("B|", built.body)))
    let content: str = str_concat(header, str_concat("\n", built.body))
    match fs_write_atomic(s.snap_path, content) {
        Ok(_) => {
            match fs_write_atomic(s.wal_path, "") {
                Ok(_) => {
                    let _synced: res[i64, str] = fs_sync(s.dir)
                    return Ok(KvStore { dir: s.dir, wal_path: s.wal_path, snap_path: s.snap_path, base_seq: s.seq, base_root: root, seq: s.seq, last_leaf: str_concat(root, ""), leaves_nl: "", keys_nl: built.keys_nl, entries: s.entries, torn_tail: false, wal_valid_len: 0 })
                }
                Err(e) => return Err(e),
            }
        }
        Err(e) => return Err(e),
    }
}

pub fn kv_verify(s: KvStore) -> bool
    uses [FS.Read]
{
    match kv_open(s.dir) {
        Ok(fresh) => return fresh.seq == s.seq && str_eq(kv_root(fresh), kv_root(s)) && fresh.entries.len() == s.entries.len(),
        Err(_) => return false,
    }
}

pub fn kv_record_index(s: KvStore, seq: i64) -> i64 {
    if s.base_seq == 0 {
        return seq - 1
    }
    return 1 + seq - s.base_seq - 1
}

pub fn kv_record_proof(s: KvStore, seq: i64) -> opt[str] {
    if seq <= 0 || seq > s.seq {
        return None
    }
    return kv_merkle_proof(kv_epoch_leaves(s), kv_record_index(s, seq))
}

pub fn kv_record_leaf(s: KvStore, seq: i64) -> opt[str] {
    if seq <= s.base_seq || seq > s.seq {
        return None
    }
    return Some(kv_line_at(s.leaves_nl, seq - s.base_seq - 1))
}

// --- Pure tests (run with `isurus test`) ---------------------------------------

pub fn test_merkle_proof_roundtrip() -> bool {
    let mut leaves: str = ""
    let mut i: i64 = 0
    while i < 7 {
        leaves = kv_nl_append(leaves, kv_merkle_leaf(str_concat("item-", i64_to_str(i))))
        i = i + 1
    }
    let root: str = kv_merkle_root(leaves)
    let mut ok: bool = true
    let mut j: i64 = 0
    while j < 7 {
        match kv_merkle_proof(leaves, j) {
            Some(proof) => {
                if !kv_merkle_verify(kv_line_at(leaves, j), proof, root) {
                    ok = false
                }
                if kv_merkle_verify(kv_merkle_leaf("tampered"), proof, root) {
                    ok = false
                }
            }
            None => ok = false,
        }
        j = j + 1
    }
    return ok
}

pub fn test_record_roundtrip_and_tamper() -> bool {
    let rec: WalRecord = kv_make_record(1, "P", "k|ey\nline", "value|with\nnewline", kv_zero_hash())
    let line: str = kv_encode_record(rec)
    let back: WalDecoded = kv_decode_record(line, 0)
    if !back.ok {
        return false
    }
    let ok: bool = back.rec.seq == 1 && str_eq(back.rec.key, "k|ey\nline") && str_eq(back.rec.value, "value|with\nnewline") && back.rec.end_pos == str_len(line)
    let truncated: WalDecoded = kv_decode_record(str_slice(line, 0, str_len(line) - 1), 0)
    return ok && !truncated.ok
}

pub fn test_snapshot_roundtrip() -> bool {
    let mut entries: map[str, str] = map[str, str]()
    entries.set("a", "1")
    entries.set("b\nkey", "2|3")
    let keys: str = kv_keys_append(kv_keys_append("", "a"), "b\nkey")
    let built: SnapOut = kv_build_snapshot(keys, entries)
    let raw: str = str_concat(str_concat(str_concat(str_concat(str_concat(str_concat("KVWAL1|4|", kv_zero_hash()), "|2|"), i64_to_str(str_len(built.body))), "|"), kv_hash_hex(str_concat("B|", built.body))), str_concat("\n", built.body))
    let sd: SnapDecoded = kv_parse_snapshot(raw)
    if !sd.ok {
        return false
    }
    let a: str = match sd.snap.entries.get("a") { Some(v) => v, None => "" }
    let b: str = match sd.snap.entries.get("b\nkey") { Some(v) => v, None => "" }
    return sd.snap.seq == 4 && sd.snap.entries.len() == 2 && str_eq(a, "1") && str_eq(b, "2|3")
}
