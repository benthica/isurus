mod micro_mind_journal

import kv_wal

// M2: tamper-evident learning memory and model checkpoint journal backed by
// kv_wal. All floating-point metrics (confidence, reward, error rate) use
// fixed-point basis points (10000 bp = 1.0) because Isurus stdlib exposes no
// str_to_f64 builtin.

pub struct JournalEvent {
    id: i64,
    ts: i64,
    features_hash: str,
    rule_ver: i64,
    tier: str,
    action: str,
    confidence_bp: i64,
    reward_bp: i64,
}

pub struct JournalEventDecoded {
    ok: bool,
    ev: JournalEvent,
}

pub struct ModelCheckpoint {
    gen: i64,
    parent_gen: i64,
    err_rate_bp: i64,
    samples: i64,
    ts: i64,
    weights_hash: str,
    weights_blob: str,
}

pub struct CheckpointDecoded {
    ok: bool,
    ckpt: ModelCheckpoint,
}

pub struct Journal {
    store: KvStore,
    next_ev: i64,
    active_gen: i64,
    prev_gen: i64,
    rollback_count: i64,
}

pub struct RollbackResult {
    rolled_back: bool,
    journal: Journal,
}

pub fn mm_parse_signed_i64(s: str) -> i64 {
    let n: i64 = str_len(s)
    if n == 0 {
        return 0
    }
    if str_eq(str_slice(s, 0, 1), "-") {
        return 0 - kv_parse_i64(str_slice(s, 1, n))
    }
    return kv_parse_i64(s)
}

pub fn mm_read_i64_meta(store: KvStore, key: str, fallback: i64) -> i64 {
    match kv_get(store, key) {
        Some(v) => return mm_parse_signed_i64(v),
        None => return fallback,
    }
}

pub fn mm_event_key(id: i64) -> str {
    return str_concat("ev:", i64_to_str(id))
}

pub fn mm_ckpt_key(gen: i64) -> str {
    return str_concat("ckpt:", i64_to_str(gen))
}

pub fn mm_rollback_key(count: i64) -> str {
    return str_concat("rb:", i64_to_str(count))
}

pub fn mm_weights_hash(weights_blob: str) -> str {
    return kv_hash_hex(str_concat("M|", weights_blob))
}

pub fn mm_encode_event(ev: JournalEvent) -> str {
    let mut out: str = "J1|"
    out = str_concat(out, i64_to_str(ev.ts))
    out = str_concat(out, "|")
    out = str_concat(out, ev.features_hash)
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(ev.rule_ver))
    out = str_concat(out, "|")
    out = str_concat(out, ev.tier)
    out = str_concat(out, "|")
    out = str_concat(out, ev.action)
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(ev.confidence_bp))
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(ev.reward_bp))
    return out
}

pub fn mm_bad_event() -> JournalEventDecoded {
    return JournalEventDecoded { ok: false, ev: JournalEvent { id: 0, ts: 0, features_hash: "", rule_ver: 0, tier: "", action: "", confidence_bp: 0, reward_bp: 0 } }
}

pub fn mm_decode_event(id: i64, raw: str) -> JournalEventDecoded {
    if !str_eq(kv_field_at(raw, 0), "J1") {
        return mm_bad_event()
    }
    let ts: i64 = mm_parse_signed_i64(kv_field_at(raw, 1))
    let fhash: str = kv_field_at(raw, 2)
    if str_len(fhash) != 64 {
        return mm_bad_event()
    }
    let rule_ver: i64 = kv_parse_i64(kv_field_at(raw, 3))
    let tier: str = kv_field_at(raw, 4)
    let action: str = kv_field_at(raw, 5)
    let conf_bp: i64 = kv_parse_i64(kv_field_at(raw, 6))
    let reward_bp: i64 = mm_parse_signed_i64(kv_field_at(raw, 7))
    if conf_bp < 0 || conf_bp > 10000 {
        return mm_bad_event()
    }
    return JournalEventDecoded { ok: true, ev: JournalEvent { id: id, ts: ts, features_hash: fhash, rule_ver: rule_ver, tier: tier, action: action, confidence_bp: conf_bp, reward_bp: reward_bp } }
}

pub fn mm_encode_checkpoint(c: ModelCheckpoint) -> str {
    let wh: str = mm_weights_hash(c.weights_blob)
    let mut out: str = "C1|"
    out = str_concat(out, i64_to_str(c.gen))
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(c.parent_gen))
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(c.err_rate_bp))
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(c.samples))
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(c.ts))
    out = str_concat(out, "|")
    out = str_concat(out, wh)
    out = str_concat(out, "|")
    out = str_concat(out, i64_to_str(str_len(c.weights_blob)))
    out = str_concat(out, "|")
    out = str_concat(out, c.weights_blob)
    return out
}

pub fn mm_bad_checkpoint() -> CheckpointDecoded {
    return CheckpointDecoded { ok: false, ckpt: ModelCheckpoint { gen: -1, parent_gen: -1, err_rate_bp: 0, samples: 0, ts: 0, weights_hash: "", weights_blob: "" } }
}

pub fn mm_decode_checkpoint(raw: str) -> CheckpointDecoded {
    let total: i64 = str_len(raw)
    if !str_starts_with(raw, "C1|") {
        return mm_bad_checkpoint()
    }
    let mut pos: i64 = 3
    let p1: i64 = kv_find_char(raw, "|", pos)
    if p1 < 0 {
        return mm_bad_checkpoint()
    }
    let gen: i64 = kv_parse_i64(str_slice(raw, pos, p1))
    pos = p1 + 1
    let p2: i64 = kv_find_char(raw, "|", pos)
    if p2 < 0 {
        return mm_bad_checkpoint()
    }
    let parent_gen: i64 = mm_parse_signed_i64(str_slice(raw, pos, p2))
    pos = p2 + 1
    let p3: i64 = kv_find_char(raw, "|", pos)
    if p3 < 0 {
        return mm_bad_checkpoint()
    }
    let err_bp: i64 = kv_parse_i64(str_slice(raw, pos, p3))
    pos = p3 + 1
    let p4: i64 = kv_find_char(raw, "|", pos)
    if p4 < 0 {
        return mm_bad_checkpoint()
    }
    let samples: i64 = kv_parse_i64(str_slice(raw, pos, p4))
    pos = p4 + 1
    let p5: i64 = kv_find_char(raw, "|", pos)
    if p5 < 0 {
        return mm_bad_checkpoint()
    }
    let ts: i64 = mm_parse_signed_i64(str_slice(raw, pos, p5))
    pos = p5 + 1
    if pos + 64 >= total {
        return mm_bad_checkpoint()
    }
    let wh: str = str_slice(raw, pos, pos + 64)
    pos = pos + 64
    if !str_eq(str_slice(raw, pos, pos + 1), "|") {
        return mm_bad_checkpoint()
    }
    pos = pos + 1
    let p7: i64 = kv_find_char(raw, "|", pos)
    if p7 < 0 {
        return mm_bad_checkpoint()
    }
    let wlen: i64 = kv_parse_i64(str_slice(raw, pos, p7))
    pos = p7 + 1
    if wlen < 0 || wlen != total - pos {
        return mm_bad_checkpoint()
    }
    let blob: str = str_slice(raw, pos, pos + wlen)
    if !str_eq(wh, mm_weights_hash(blob)) {
        return mm_bad_checkpoint()
    }
    return CheckpointDecoded { ok: true, ckpt: ModelCheckpoint { gen: gen, parent_gen: parent_gen, err_rate_bp: err_bp, samples: samples, ts: ts, weights_hash: wh, weights_blob: blob } }
}

pub fn mm_hydrate(store: KvStore) -> Journal {
    let next_ev: i64 = mm_read_i64_meta(store, "meta:next_ev", 1)
    let active_gen: i64 = mm_read_i64_meta(store, "meta:active_gen", -1)
    let prev_gen: i64 = mm_read_i64_meta(store, "meta:prev_gen", -1)
    let rb_count: i64 = mm_read_i64_meta(store, "meta:rollback_count", 0)
    return Journal { store: store, next_ev: next_ev, active_gen: active_gen, prev_gen: prev_gen, rollback_count: rb_count }
}

pub fn mm_init(dir: str) -> res[Journal, str]
    uses [FS.Read, FS.Write]
{
    let store: KvStore = kv_init(dir)?
    return Ok(mm_hydrate(store))
}

pub fn mm_open(dir: str) -> res[Journal, str]
    uses [FS.Read]
{
    let store: KvStore = kv_open(dir)?
    return Ok(mm_hydrate(store))
}

pub fn mm_torn_tail(j: Journal) -> bool {
    return kv_torn_tail(j.store)
}

pub fn mm_verify(j: Journal) -> bool
    uses [FS.Read]
{
    return kv_verify(j.store)
}

pub fn mm_root(j: Journal) -> str {
    return kv_root(j.store)
}

pub fn mm_seq(j: Journal) -> i64 {
    return kv_seq(j.store)
}

pub fn mm_compact(j: Journal) -> res[Journal, str]
    uses [FS.Read, FS.Write]
{
    let st: KvStore = kv_compact(j.store)?
    return Ok(Journal { store: st, next_ev: j.next_ev, active_gen: j.active_gen, prev_gen: j.prev_gen, rollback_count: j.rollback_count })
}

pub fn mm_append_event(
    j: Journal,
    ts: i64,
    features_hash: str,
    rule_ver: i64,
    tier: str,
    action: str,
    confidence_bp: i64,
    reward_bp: i64
) -> res[Journal, str]
    uses [FS.Read, FS.Write]
{
    if str_len(features_hash) != 64 {
        return Err("mm_append_event: features_hash must be 64 hex chars")
    }
    if confidence_bp < 0 || confidence_bp > 10000 {
        return Err("mm_append_event: confidence_bp out of range 0..10000")
    }
    if str_contains(tier, "|") || str_contains(action, "|") {
        return Err("mm_append_event: tier/action must not contain '|'")
    }
    let id: i64 = j.next_ev
    let ev: JournalEvent = JournalEvent { id: id, ts: ts, features_hash: features_hash, rule_ver: rule_ver, tier: tier, action: action, confidence_bp: confidence_bp, reward_bp: reward_bp }
    let mut st: KvStore = kv_put(j.store, mm_event_key(id), mm_encode_event(ev))?
    st = kv_put(st, "meta:next_ev", i64_to_str(id + 1))?
    return Ok(Journal { store: st, next_ev: id + 1, active_gen: j.active_gen, prev_gen: j.prev_gen, rollback_count: j.rollback_count })
}

pub fn mm_get_event(j: Journal, id: i64) -> JournalEventDecoded {
    match kv_get(j.store, mm_event_key(id)) {
        Some(raw) => return mm_decode_event(id, raw),
        None => return mm_bad_event(),
    }
}

pub fn mm_save_checkpoint(
    j: Journal,
    gen: i64,
    err_rate_bp: i64,
    samples: i64,
    ts: i64,
    weights_blob: str
) -> res[Journal, str]
    uses [FS.Read, FS.Write]
{
    if gen < 0 || err_rate_bp < 0 || err_rate_bp > 10000 {
        return Err("mm_save_checkpoint: invalid gen or err_rate_bp")
    }
    let parent_gen: i64 = j.active_gen
    let ckpt: ModelCheckpoint = ModelCheckpoint { gen: gen, parent_gen: parent_gen, err_rate_bp: err_rate_bp, samples: samples, ts: ts, weights_hash: mm_weights_hash(weights_blob), weights_blob: weights_blob }
    let mut st: KvStore = kv_put(j.store, mm_ckpt_key(gen), mm_encode_checkpoint(ckpt))?
    st = kv_put(st, "meta:prev_gen", i64_to_str(parent_gen))?
    st = kv_put(st, "meta:active_gen", i64_to_str(gen))?
    return Ok(Journal { store: st, next_ev: j.next_ev, active_gen: gen, prev_gen: parent_gen, rollback_count: j.rollback_count })
}

pub fn mm_load_generation(j: Journal, gen: i64) -> CheckpointDecoded {
    if gen < 0 {
        return mm_bad_checkpoint()
    }
    match kv_get(j.store, mm_ckpt_key(gen)) {
        Some(raw) => return mm_decode_checkpoint(raw),
        None => return mm_bad_checkpoint(),
    }
}

pub fn mm_load_active(j: Journal) -> CheckpointDecoded {
    return mm_load_generation(j, j.active_gen)
}

pub fn mm_maybe_rollback(
    j: Journal,
    observed_err_bp: i64,
    max_err_bp: i64,
    ts: i64
) -> res[RollbackResult, str]
    uses [FS.Read, FS.Write]
{
    if observed_err_bp <= max_err_bp || j.prev_gen < 0 {
        return Ok(RollbackResult { rolled_back: false, journal: j })
    }
    let prev: CheckpointDecoded = mm_load_generation(j, j.prev_gen)
    if !prev.ok {
        return Err("mm_maybe_rollback: previous checkpoint missing or corrupt")
    }
    let next_rb: i64 = j.rollback_count + 1
    let mut rb_val: str = "RB1|"
    rb_val = str_concat(rb_val, i64_to_str(ts))
    rb_val = str_concat(rb_val, "|")
    rb_val = str_concat(rb_val, i64_to_str(j.active_gen))
    rb_val = str_concat(rb_val, "|")
    rb_val = str_concat(rb_val, i64_to_str(j.prev_gen))
    rb_val = str_concat(rb_val, "|")
    rb_val = str_concat(rb_val, i64_to_str(observed_err_bp))
    rb_val = str_concat(rb_val, "|")
    rb_val = str_concat(rb_val, i64_to_str(max_err_bp))
    let mut st: KvStore = kv_put(j.store, "meta:active_gen", i64_to_str(j.prev_gen))?
    st = kv_put(st, mm_rollback_key(next_rb), rb_val)?
    st = kv_put(st, "meta:rollback_count", i64_to_str(next_rb))?
    return Ok(RollbackResult { rolled_back: true, journal: Journal { store: st, next_ev: j.next_ev, active_gen: j.prev_gen, prev_gen: prev.ckpt.parent_gen, rollback_count: next_rb } })
}

pub fn test_event_roundtrip_and_signed_reward() -> bool {
    let ev: JournalEvent = JournalEvent { id: 1, ts: 1700000000000, features_hash: kv_zero_hash(), rule_ver: 3, tier: "fast", action: "allow", confidence_bp: 9250, reward_bp: -250 }
    let enc: str = mm_encode_event(ev)
    let dec: JournalEventDecoded = mm_decode_event(1, enc)
    return dec.ok && dec.ev.rule_ver == 3 && dec.ev.confidence_bp == 9250 && dec.ev.reward_bp == -250 && str_eq(dec.ev.action, "allow")
}

pub fn test_checkpoint_roundtrip_and_tamper() -> bool {
    let blob: str = "w0=100|w1=-50\nb=12"
    let ckpt: ModelCheckpoint = ModelCheckpoint { gen: 2, parent_gen: 1, err_rate_bp: 450, samples: 1200, ts: 1700000001000, weights_hash: mm_weights_hash(blob), weights_blob: blob }
    let enc: str = mm_encode_checkpoint(ckpt)
    let dec: CheckpointDecoded = mm_decode_checkpoint(enc)
    let bad: CheckpointDecoded = mm_decode_checkpoint(str_replace(enc, "w0=100", "w0=999"))
    return dec.ok && dec.ckpt.gen == 2 && dec.ckpt.parent_gen == 1 && str_eq(dec.ckpt.weights_blob, blob) && !bad.ok
}
