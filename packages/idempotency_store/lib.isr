mod idempotency_store

// Idempotency key lifecycle state.
pub enum IdemState {
    Empty,
    InFlight,
    Completed,
}

// Decision returned by `begin_request`.
pub enum BeginAction {
    Execute,
    Replay,
    Conflict,
    InFlight,
    Invalid,
}

// Record view for a single idempotency key.
// `state` stores the integer tag from `idem_state_to_i64(IdemState.*)`
// to avoid Isurus C codegen struct-before-enum ordering issues.
pub struct IdemEntry {
    key: str,
    state: i64,
    request_hash: str,
    status_code: i64,
    response_body: str,
    created_at_ms: i64,
    expires_at_ms: i64,
}

// Pure, immutable idempotency store snapshot using parallel primitive vecs
// (avoids Isurus C codegen struct-before-vec-of-struct ordering issues).
pub struct IdemStore {
    keys: vec[str],
    states: vec[i64],
    request_hashes: vec[str],
    status_codes: vec[i64],
    response_bodies: vec[str],
    created_at_ms: vec[i64],
    expires_at_ms: vec[i64],
    ttl_ms: i64,
    max_entries: i64,
}

// Result of `begin_request`.
// `action` stores the integer tag from `begin_action_to_i64(BeginAction.*)`.
pub struct BeginResult {
    store: IdemStore,
    action: i64,
    entry: IdemEntry,
    ok: bool,
    err: str,
}

// Result of `complete_request` or `abort_request`.
pub struct StoreResult {
    store: IdemStore,
    entry: IdemEntry,
    ok: bool,
    err: str,
}

// Result of `evict_expired`.
pub struct EvictResult {
    store: IdemStore,
    evicted: i64,
    ok: bool,
    err: str,
}

// Converts an IdemState variant to its integer tag.
pub fn idem_state_to_i64(s: IdemState) -> i64
    uses []
{
    match s {
        IdemState.Empty => return 0,
        IdemState.InFlight => return 1,
        IdemState.Completed => return 2,
    }
}

// Converts an integer tag back to an IdemState variant.
// Unknown tags fail closed to IdemState.InFlight to prevent duplicate execution.
pub fn idem_state_from_i64(tag: i64) -> IdemState
    uses []
{
    if tag == 0 {
        return IdemState.Empty
    }
    if tag == 1 {
        return IdemState.InFlight
    }
    if tag == 2 {
        return IdemState.Completed
    }
    return IdemState.InFlight
}

// Returns the human-readable name for an IdemState variant.
pub fn idem_state_name(s: IdemState) -> str
    uses []
{
    match s {
        IdemState.Empty => return "Empty",
        IdemState.InFlight => return "InFlight",
        IdemState.Completed => return "Completed",
    }
}

// Converts a BeginAction variant to its integer tag.
pub fn begin_action_to_i64(a: BeginAction) -> i64
    uses []
{
    match a {
        BeginAction.Execute => return 0,
        BeginAction.Replay => return 1,
        BeginAction.Conflict => return 2,
        BeginAction.InFlight => return 3,
        BeginAction.Invalid => return 4,
    }
}

// Converts an integer tag back to a BeginAction variant.
// Unknown tags fail closed to BeginAction.Invalid.
pub fn begin_action_from_i64(tag: i64) -> BeginAction
    uses []
{
    if tag == 0 {
        return BeginAction.Execute
    }
    if tag == 1 {
        return BeginAction.Replay
    }
    if tag == 2 {
        return BeginAction.Conflict
    }
    if tag == 3 {
        return BeginAction.InFlight
    }
    return BeginAction.Invalid
}

// Returns the human-readable name for a BeginAction variant.
pub fn begin_action_name(a: BeginAction) -> str
    uses []
{
    match a {
        BeginAction.Execute => return "Execute",
        BeginAction.Replay => return "Replay",
        BeginAction.Conflict => return "Conflict",
        BeginAction.InFlight => return "InFlight",
        BeginAction.Invalid => return "Invalid",
    }
}

// Returns the typed IdemState for an entry.
pub fn entry_state(entry: IdemEntry) -> IdemState
    uses []
{
    return idem_state_from_i64(entry.state)
}

// Returns the typed BeginAction for a BeginResult.
pub fn begin_result_action(res: BeginResult) -> BeginAction
    uses []
{
    return begin_action_from_i64(res.action)
}

// Constructs an empty placeholder entry.
pub fn entry_empty(key: str) -> IdemEntry
    uses []
{
    return IdemEntry {
        key: key,
        state: 0,
        request_hash: "",
        status_code: 0,
        response_body: "",
        created_at_ms: 0,
        expires_at_ms: 0,
    }
}

fn entry_at(store: IdemStore, idx: i64) -> IdemEntry
    uses []
{
    return IdemEntry {
        key: store.keys[idx],
        state: store.states[idx],
        request_hash: store.request_hashes[idx],
        status_code: store.status_codes[idx],
        response_body: store.response_bodies[idx],
        created_at_ms: store.created_at_ms[idx],
        expires_at_ms: store.expires_at_ms[idx],
    }
}

// Validates that a token is strictly safe ASCII [A-Za-z0-9-_.:~] within [min_len, max_len].
// Rejects whitespace, CR/LF, quotes, control characters, and non-ASCII bytes.
pub fn is_valid_token(value: str, min_len: i64, max_len: i64) -> bool
    uses []
{
    if min_len <= 0 || max_len < min_len {
        return false
    }
    let n = str_len(value)
    if n < min_len || n > max_len {
        return false
    }
    let allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:~"
    let mut i = 0
    while i < n {
        let ch = str_slice(value, i, i + 1)
        if !str_contains(allowed, ch) {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates an API idempotency key: safe ASCII, length 1..=128, no whitespace/CRLF.
pub fn is_valid_key(key: str) -> bool
    uses []
{
    return is_valid_token(key, 1, 128)
}

// Validates a request payload hash/fingerprint: safe ASCII, length 1..=128, no whitespace/CRLF.
pub fn is_valid_request_hash(req_hash: str) -> bool
    uses []
{
    return is_valid_token(req_hash, 1, 128)
}

// Creates a new empty idempotency store with the given TTL (ms) and max entry limit.
pub fn store_new(ttl_ms: i64, max_entries: i64) -> IdemStore
    uses []
{
    let k: vec[str] = []
    let st: vec[i64] = []
    let rh: vec[str] = []
    let sc: vec[i64] = []
    let rb: vec[str] = []
    let cr: vec[i64] = []
    let ex: vec[i64] = []
    return IdemStore {
        keys: k,
        states: st,
        request_hashes: rh,
        status_codes: sc,
        response_bodies: rb,
        created_at_ms: cr,
        expires_at_ms: ex,
        ttl_ms: ttl_ms,
        max_entries: max_entries,
    }
}

// Returns the number of entries currently in the store.
pub fn store_len(store: IdemStore) -> i64
    uses []
    post(r) => r >= 0
{
    return store.keys.len()
}

fn find_entry_index(keys: vec[str], key: str) -> i64
    uses []
{
    let mut i = 0
    while i < keys.len() {
        if str_eq(keys[i], key) {
            return i
        }
        i = i + 1
    }
    return -1
}

// Returns true if `key` is currently present in the store.
pub fn store_has_key(store: IdemStore, key: str) -> bool
    uses []
{
    return find_entry_index(store.keys, key) >= 0
}

// Returns the current IdemState for `key`, or IdemState.Empty if absent.
pub fn store_get_state(store: IdemStore, key: str) -> IdemState
    uses []
{
    let idx = find_entry_index(store.keys, key)
    if idx < 0 {
        return IdemState.Empty
    }
    return idem_state_from_i64(store.states[idx])
}

// Checks whether `now_ms` has regressed before `entry.created_at_ms`.
pub fn is_clock_regressed(entry: IdemEntry, now_ms: i64) -> bool
    uses []
{
    return now_ms < 0 || now_ms < entry.created_at_ms || entry.expires_at_ms < entry.created_at_ms
}

// Returns true if `entry` is expired at `now_ms`.
// Fails closed (returns false) on clock regression or negative timestamps so active keys are not evicted prematurely.
pub fn is_entry_expired(entry: IdemEntry, now_ms: i64) -> bool
    uses []
{
    if is_clock_regressed(entry, now_ms) {
        return false
    }
    return now_ms >= entry.expires_at_ms
}

fn add_ttl_checked(now_ms: i64, ttl_ms: i64) -> i64
    uses []
{
    if now_ms < 0 || ttl_ms <= 0 {
        return -1
    }
    let max_i64 = 9223372036854775807
    if now_ms > max_i64 - ttl_ms {
        return -1
    }
    return now_ms + ttl_ms
}

fn store_replace_at(store: IdemStore, idx: i64, item: IdemEntry) -> IdemStore
    uses []
{
    let mut k: vec[str] = []
    let mut st: vec[i64] = []
    let mut rh: vec[str] = []
    let mut sc: vec[i64] = []
    let mut rb: vec[str] = []
    let mut cr: vec[i64] = []
    let mut ex: vec[i64] = []
    let mut i = 0
    while i < store.keys.len() {
        if i == idx {
            k.push(item.key)
            st.push(item.state)
            rh.push(item.request_hash)
            sc.push(item.status_code)
            rb.push(item.response_body)
            cr.push(item.created_at_ms)
            ex.push(item.expires_at_ms)
        } else {
            k.push(store.keys[i])
            st.push(store.states[i])
            rh.push(store.request_hashes[i])
            sc.push(store.status_codes[i])
            rb.push(store.response_bodies[i])
            cr.push(store.created_at_ms[i])
            ex.push(store.expires_at_ms[i])
        }
        i = i + 1
    }
    return IdemStore {
        keys: k,
        states: st,
        request_hashes: rh,
        status_codes: sc,
        response_bodies: rb,
        created_at_ms: cr,
        expires_at_ms: ex,
        ttl_ms: store.ttl_ms,
        max_entries: store.max_entries,
    }
}

fn store_remove_at(store: IdemStore, idx: i64) -> IdemStore
    uses []
{
    let mut k: vec[str] = []
    let mut st: vec[i64] = []
    let mut rh: vec[str] = []
    let mut sc: vec[i64] = []
    let mut rb: vec[str] = []
    let mut cr: vec[i64] = []
    let mut ex: vec[i64] = []
    let mut i = 0
    while i < store.keys.len() {
        if i != idx {
            k.push(store.keys[i])
            st.push(store.states[i])
            rh.push(store.request_hashes[i])
            sc.push(store.status_codes[i])
            rb.push(store.response_bodies[i])
            cr.push(store.created_at_ms[i])
            ex.push(store.expires_at_ms[i])
        }
        i = i + 1
    }
    return IdemStore {
        keys: k,
        states: st,
        request_hashes: rh,
        status_codes: sc,
        response_bodies: rb,
        created_at_ms: cr,
        expires_at_ms: ex,
        ttl_ms: store.ttl_ms,
        max_entries: store.max_entries,
    }
}

fn store_push_entry(store: IdemStore, item: IdemEntry) -> IdemStore
    uses []
{
    let mut k: vec[str] = []
    let mut st: vec[i64] = []
    let mut rh: vec[str] = []
    let mut sc: vec[i64] = []
    let mut rb: vec[str] = []
    let mut cr: vec[i64] = []
    let mut ex: vec[i64] = []
    let mut i = 0
    while i < store.keys.len() {
        k.push(store.keys[i])
        st.push(store.states[i])
        rh.push(store.request_hashes[i])
        sc.push(store.status_codes[i])
        rb.push(store.response_bodies[i])
        cr.push(store.created_at_ms[i])
        ex.push(store.expires_at_ms[i])
        i = i + 1
    }
    k.push(item.key)
    st.push(item.state)
    rh.push(item.request_hash)
    sc.push(item.status_code)
    rb.push(item.response_body)
    cr.push(item.created_at_ms)
    ex.push(item.expires_at_ms)
    return IdemStore {
        keys: k,
        states: st,
        request_hashes: rh,
        status_codes: sc,
        response_bodies: rb,
        created_at_ms: cr,
        expires_at_ms: ex,
        ttl_ms: store.ttl_ms,
        max_entries: store.max_entries,
    }
}

// Begins processing an API request guarded by `key` and `request_hash` at `now_ms`.
// Returns:
// - Execute (ok=true): new or expired key claimed as InFlight.
// - Replay (ok=true): completed unexpired key with matching request_hash.
// - Conflict (ok=false): active key with mismatched request_hash.
// - InFlight (ok=false): active InFlight key with matching request_hash.
// - Invalid (ok=false): invalid key/hash/ttl/clock, clock regression, or store full.
pub fn begin_request(store: IdemStore, key: str, request_hash: str, now_ms: i64) -> BeginResult
    uses []
{
    if !is_valid_key(key) {
        return BeginResult {
            store: store,
            action: 4,
            entry: entry_empty(key),
            ok: false,
            err: "invalid_key",
        }
    }
    if !is_valid_request_hash(request_hash) {
        return BeginResult {
            store: store,
            action: 4,
            entry: entry_empty(key),
            ok: false,
            err: "invalid_request_hash",
        }
    }
    if store.ttl_ms <= 0 {
        return BeginResult {
            store: store,
            action: 4,
            entry: entry_empty(key),
            ok: false,
            err: "invalid_ttl",
        }
    }
    if now_ms < 0 {
        return BeginResult {
            store: store,
            action: 4,
            entry: entry_empty(key),
            ok: false,
            err: "invalid_clock",
        }
    }

    let idx = find_entry_index(store.keys, key)
    if idx >= 0 {
        let existing = entry_at(store, idx)
        if is_clock_regressed(existing, now_ms) {
            return BeginResult {
                store: store,
                action: 4,
                entry: existing,
                ok: false,
                err: "clock_regression",
            }
        }
        if existing.state == 0 || is_entry_expired(existing, now_ms) {
            let exp = add_ttl_checked(now_ms, store.ttl_ms)
            if exp < 0 {
                return BeginResult {
                    store: store,
                    action: 4,
                    entry: existing,
                    ok: false,
                    err: "clock_overflow",
                }
            }
            let claimed = IdemEntry {
                key: key,
                state: 1,
                request_hash: request_hash,
                status_code: 0,
                response_body: "",
                created_at_ms: now_ms,
                expires_at_ms: exp,
            }
            let next_store = store_replace_at(store, idx, claimed)
            return BeginResult {
                store: next_store,
                action: 0,
                entry: claimed,
                ok: true,
                err: "",
            }
        }
        if !str_eq(existing.request_hash, request_hash) {
            return BeginResult {
                store: store,
                action: 2,
                entry: existing,
                ok: false,
                err: "request_hash_mismatch",
            }
        }
        if existing.state == 1 {
            return BeginResult {
                store: store,
                action: 3,
                entry: existing,
                ok: false,
                err: "request_in_flight",
            }
        }
        if existing.state == 2 {
            return BeginResult {
                store: store,
                action: 1,
                entry: existing,
                ok: true,
                err: "",
            }
        }
        return BeginResult {
            store: store,
            action: 4,
            entry: existing,
            ok: false,
            err: "invalid_state",
        }
    }

    if store.max_entries > 0 && store.keys.len() >= store.max_entries {
        return BeginResult {
            store: store,
            action: 4,
            entry: entry_empty(key),
            ok: false,
            err: "store_full",
        }
    }

    let exp = add_ttl_checked(now_ms, store.ttl_ms)
    if exp < 0 {
        return BeginResult {
            store: store,
            action: 4,
            entry: entry_empty(key),
            ok: false,
            err: "clock_overflow",
        }
    }

    let claimed = IdemEntry {
        key: key,
        state: 1,
        request_hash: request_hash,
        status_code: 0,
        response_body: "",
        created_at_ms: now_ms,
        expires_at_ms: exp,
    }
    let next_store = store_push_entry(store, claimed)
    return BeginResult {
        store: next_store,
        action: 0,
        entry: claimed,
        ok: true,
        err: "",
    }
}

// Transitions an InFlight entry to Completed and stores the response for future replay.
// Fails closed on clock regression, missing key, already completed, or invalid inputs.
pub fn complete_request(store: IdemStore, key: str, status_code: i64, response_body: str, now_ms: i64) -> StoreResult
    uses []
{
    if !is_valid_key(key) {
        return StoreResult { store: store, entry: entry_empty(key), ok: false, err: "invalid_key" }
    }
    if store.ttl_ms <= 0 {
        return StoreResult { store: store, entry: entry_empty(key), ok: false, err: "invalid_ttl" }
    }
    if now_ms < 0 {
        return StoreResult { store: store, entry: entry_empty(key), ok: false, err: "invalid_clock" }
    }
    let idx = find_entry_index(store.keys, key)
    if idx < 0 {
        return StoreResult { store: store, entry: entry_empty(key), ok: false, err: "key_not_found" }
    }
    let existing = entry_at(store, idx)
    if is_clock_regressed(existing, now_ms) {
        return StoreResult { store: store, entry: existing, ok: false, err: "clock_regression" }
    }
    if existing.state == 2 {
        return StoreResult { store: store, entry: existing, ok: false, err: "already_completed" }
    }
    if existing.state != 1 {
        return StoreResult { store: store, entry: existing, ok: false, err: "not_in_flight" }
    }
    let exp = add_ttl_checked(now_ms, store.ttl_ms)
    if exp < 0 {
        return StoreResult { store: store, entry: existing, ok: false, err: "clock_overflow" }
    }
    let done = IdemEntry {
        key: existing.key,
        state: 2,
        request_hash: existing.request_hash,
        status_code: status_code,
        response_body: response_body,
        created_at_ms: existing.created_at_ms,
        expires_at_ms: exp,
    }
    let next_store = store_replace_at(store, idx, done)
    return StoreResult { store: next_store, entry: done, ok: true, err: "" }
}

// Aborts an InFlight entry, removing it back to Empty so the caller may retry.
// Refuses to abort Completed or missing entries.
pub fn abort_request(store: IdemStore, key: str) -> StoreResult
    uses []
{
    if !is_valid_key(key) {
        return StoreResult { store: store, entry: entry_empty(key), ok: false, err: "invalid_key" }
    }
    let idx = find_entry_index(store.keys, key)
    if idx < 0 {
        return StoreResult { store: store, entry: entry_empty(key), ok: false, err: "key_not_found" }
    }
    let existing = entry_at(store, idx)
    if existing.state == 2 {
        return StoreResult { store: store, entry: existing, ok: false, err: "already_completed" }
    }
    if existing.state != 1 {
        return StoreResult { store: store, entry: existing, ok: false, err: "not_in_flight" }
    }
    let next_store = store_remove_at(store, idx)
    return StoreResult { store: next_store, entry: entry_empty(key), ok: true, err: "" }
}

// Evicts all entries whose TTL has expired at `now_ms`.
// Fails closed on negative timestamps or clock regression (returns store unchanged, evicted = 0).
pub fn evict_expired(store: IdemStore, now_ms: i64) -> EvictResult
    uses []
{
    if now_ms < 0 {
        return EvictResult { store: store, evicted: 0, ok: false, err: "invalid_clock" }
    }
    let mut i = 0
    while i < store.keys.len() {
        let e = entry_at(store, i)
        if is_clock_regressed(e, now_ms) {
            return EvictResult { store: store, evicted: 0, ok: false, err: "clock_regression" }
        }
        i = i + 1
    }
    let mut k: vec[str] = []
    let mut st: vec[i64] = []
    let mut rh: vec[str] = []
    let mut sc: vec[i64] = []
    let mut rb: vec[str] = []
    let mut cr: vec[i64] = []
    let mut ex: vec[i64] = []
    let mut evicted = 0
    let mut j = 0
    while j < store.keys.len() {
        let e = entry_at(store, j)
        if is_entry_expired(e, now_ms) {
            evicted = evicted + 1
        } else {
            k.push(e.key)
            st.push(e.state)
            rh.push(e.request_hash)
            sc.push(e.status_code)
            rb.push(e.response_body)
            cr.push(e.created_at_ms)
            ex.push(e.expires_at_ms)
        }
        j = j + 1
    }
    let next_store = IdemStore {
        keys: k,
        states: st,
        request_hashes: rh,
        status_codes: sc,
        response_bodies: rb,
        created_at_ms: cr,
        expires_at_ms: ex,
        ttl_ms: store.ttl_ms,
        max_entries: store.max_entries,
    }
    return EvictResult { store: next_store, evicted: evicted, ok: true, err: "" }
}
