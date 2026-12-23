mod crash_resync

// Pure Ratchet & Lease Crash Recovery Protocol (uses []).
// Uses linear LeaseToken for single-use consumption, BLAKE2b-256 forward-secrecy
// ratchet steps, ct_eq constant-time comparisons, monotonic recovery epochs,
// replay nonce rejection, and FIPS-204 ML-DSA-65 proof verification.

pub linear struct LeaseToken {
    claim_payload: str,
}

pub struct ResyncChallenge {
    node_id: str,
    session_id: str,
    last_epoch: i64,
    challenge_epoch: i64,
    nonce_hex: str,
    ratchet_digest_hex: str,
    challenge_digest_hex: str,
}

pub struct ResyncProof {
    node_id: str,
    session_id: str,
    recovery_epoch: i64,
    nonce_hex: str,
    ratchet_digest_hex: str,
    challenge_digest_hex: str,
    sig: bytes[3309],
}

pub struct ResyncNodeState {
    node_id: str,
    session_id: str,
    last_epoch: i64,
    ratchet_digest_hex: str,
    seen_nonces_csv: str,
    resync_count: i64,
    rejected_replays: i64,
    rejected_bad_sigs: i64,
    last_outcome: str,
}

pub fn ratchet_step_digest(prev_digest_hex: str, epoch: i64, reason: str) -> str {
    let p1: str = str_concat("sonar-ratchet-v1|", prev_digest_hex)
    let p2: str = str_concat(p1, "|epoch=")
    let p3: str = str_concat(p2, i64_to_str(epoch))
    let p4: str = str_concat(p3, "|reason=")
    return crypto_bytes_to_hex(crypto_blake2b(str_concat(p4, reason)))
}

pub fn issue_lease(session_id: str, epoch: i64, ratchet_digest_hex: str) -> LeaseToken {
    let p1: str = str_concat(session_id, "|epoch=")
    let p2: str = str_concat(p1, i64_to_str(epoch))
    let p3: str = str_concat(p2, "|rt=")
    return LeaseToken {
        claim_payload: str_concat(p3, ratchet_digest_hex),
    }
}

pub fn consume_lease(tok: LeaseToken) -> str {
    return crypto_bytes_to_hex(crypto_blake2b(tok.claim_payload))
}

pub fn resync_node_init(node_id: str, session_id: str, seed: str) -> ResyncNodeState {
    let init_rt: str = crypto_bytes_to_hex(crypto_blake2b(str_concat("resync-init|", seed)))
    return ResyncNodeState {
        node_id: node_id,
        session_id: session_id,
        last_epoch: 0,
        ratchet_digest_hex: init_rt,
        seen_nonces_csv: "",
        resync_count: 0,
        rejected_replays: 0,
        rejected_bad_sigs: 0,
        last_outcome: "INIT",
    }
}

pub fn resync_canonical_payload(
    node_id: str,
    session_id: str,
    recovery_epoch: i64,
    nonce_hex: str,
    ratchet_digest_hex: str,
    challenge_digest_hex: str,
) -> str {
    let p1: str = str_concat("isurus-resync-v1|node=", node_id)
    let p2: str = str_concat(p1, "|sid=")
    let p3: str = str_concat(p2, session_id)
    let p4: str = str_concat(p3, "|epoch=")
    let p5: str = str_concat(p4, i64_to_str(recovery_epoch))
    let p6: str = str_concat(p5, "|nonce=")
    let p7: str = str_concat(p6, nonce_hex)
    let p8: str = str_concat(p7, "|rt=")
    let p9: str = str_concat(p8, ratchet_digest_hex)
    let p10: str = str_concat(p9, "|ch=")
    return str_concat(p10, challenge_digest_hex)
}

pub fn resync_challenge_digest(
    node_id: str,
    session_id: str,
    last_epoch: i64,
    challenge_epoch: i64,
    nonce_hex: str,
    ratchet_digest_hex: str,
) -> str {
    let p1: str = str_concat("isurus-resync-ch-v1|node=", node_id)
    let p2: str = str_concat(p1, "|sid=")
    let p3: str = str_concat(p2, session_id)
    let p4: str = str_concat(p3, "|last=")
    let p5: str = str_concat(p4, i64_to_str(last_epoch))
    let p6: str = str_concat(p5, "|next=")
    let p7: str = str_concat(p6, i64_to_str(challenge_epoch))
    let p8: str = str_concat(p7, "|nonce=")
    let p9: str = str_concat(p8, nonce_hex)
    let p10: str = str_concat(p9, "|rt=")
    return crypto_bytes_to_hex(crypto_blake2b(str_concat(p10, ratchet_digest_hex)))
}

pub fn resync_make_challenge(st: ResyncNodeState, nonce_raw: str, new_ratchet_digest_hex: str) -> ResyncChallenge {
    let next_epoch: i64 = st.last_epoch + 1
    let nonce_hex: str = crypto_bytes_to_hex(crypto_blake2b(str_concat("resync-nonce|", nonce_raw)))
    let ch_digest: str = resync_challenge_digest(
        st.node_id,
        st.session_id,
        st.last_epoch,
        next_epoch,
        nonce_hex,
        new_ratchet_digest_hex,
    )
    return ResyncChallenge {
        node_id: st.node_id,
        session_id: st.session_id,
        last_epoch: st.last_epoch,
        challenge_epoch: next_epoch,
        nonce_hex: nonce_hex,
        ratchet_digest_hex: new_ratchet_digest_hex,
        challenge_digest_hex: ch_digest,
    }
}

fn nonce_already_seen(seen_csv: str, nonce_hex: str) -> bool {
    if str_len(seen_csv) == 0 || str_len(nonce_hex) == 0 {
        return false
    }
    let wrapped: str = str_concat(",", str_concat(seen_csv, ","))
    let target: str = str_concat(",", str_concat(nonce_hex, ","))
    return str_contains(wrapped, target)
}

fn record_nonce(seen_csv: str, nonce_hex: str) -> str {
    if str_len(seen_csv) == 0 {
        return nonce_hex
    }
    return str_concat(seen_csv, str_concat(",", nonce_hex))
}

pub fn resync_verify_and_apply(
    st: ResyncNodeState,
    ch: ResyncChallenge,
    proof: ResyncProof,
    pubkey: bytes[1952],
) -> ResyncNodeState {
    // 1. Replay nonce rejection
    if nonce_already_seen(st.seen_nonces_csv, proof.nonce_hex) {
        return ResyncNodeState {
            node_id: st.node_id,
            session_id: st.session_id,
            last_epoch: st.last_epoch,
            ratchet_digest_hex: st.ratchet_digest_hex,
            seen_nonces_csv: st.seen_nonces_csv,
            resync_count: st.resync_count,
            rejected_replays: st.rejected_replays + 1,
            rejected_bad_sigs: st.rejected_bad_sigs,
            last_outcome: "RESYNC_REPLAY_REJECTED",
        }
    }

    // 2. Monotonic recovery epoch enforcement (recovery_epoch > last_epoch)
    if proof.recovery_epoch <= st.last_epoch {
        return ResyncNodeState {
            node_id: st.node_id,
            session_id: st.session_id,
            last_epoch: st.last_epoch,
            ratchet_digest_hex: st.ratchet_digest_hex,
            seen_nonces_csv: st.seen_nonces_csv,
            resync_count: st.resync_count,
            rejected_replays: st.rejected_replays + 1,
            rejected_bad_sigs: st.rejected_bad_sigs,
            last_outcome: "RESYNC_REPLAY_REJECTED",
        }
    }

    // 3. Constant-time challenge binding checks
    let expected_ch_digest: str = resync_challenge_digest(
        ch.node_id,
        ch.session_id,
        ch.last_epoch,
        ch.challenge_epoch,
        ch.nonce_hex,
        ch.ratchet_digest_hex,
    )
    let binding_ok: bool = ct_eq(proof.node_id, st.node_id)
        && ct_eq(proof.session_id, st.session_id)
        && ct_eq(proof.nonce_hex, ch.nonce_hex)
        && ct_eq(proof.ratchet_digest_hex, ch.ratchet_digest_hex)
        && ct_eq(proof.challenge_digest_hex, ch.challenge_digest_hex)
        && ct_eq(ch.challenge_digest_hex, expected_ch_digest)
        && proof.recovery_epoch == ch.challenge_epoch
    if !binding_ok {
        return ResyncNodeState {
            node_id: st.node_id,
            session_id: st.session_id,
            last_epoch: st.last_epoch,
            ratchet_digest_hex: st.ratchet_digest_hex,
            seen_nonces_csv: st.seen_nonces_csv,
            resync_count: st.resync_count,
            rejected_replays: st.rejected_replays,
            rejected_bad_sigs: st.rejected_bad_sigs + 1,
            last_outcome: "RESYNC_BAD_SIG",
        }
    }

    // 4. FIPS-204 ML-DSA-65 signature verification (pure)
    let payload: str = resync_canonical_payload(
        proof.node_id,
        proof.session_id,
        proof.recovery_epoch,
        proof.nonce_hex,
        proof.ratchet_digest_hex,
        proof.challenge_digest_hex,
    )
    if !crypto_mldsa65_verify(pubkey, payload, proof.sig) {
        return ResyncNodeState {
            node_id: st.node_id,
            session_id: st.session_id,
            last_epoch: st.last_epoch,
            ratchet_digest_hex: st.ratchet_digest_hex,
            seen_nonces_csv: st.seen_nonces_csv,
            resync_count: st.resync_count,
            rejected_replays: st.rejected_replays,
            rejected_bad_sigs: st.rejected_bad_sigs + 1,
            last_outcome: "RESYNC_BAD_SIG",
        }
    }

    return ResyncNodeState {
        node_id: st.node_id,
        session_id: st.session_id,
        last_epoch: proof.recovery_epoch,
        ratchet_digest_hex: proof.ratchet_digest_hex,
        seen_nonces_csv: record_nonce(st.seen_nonces_csv, proof.nonce_hex),
        resync_count: st.resync_count + 1,
        rejected_replays: st.rejected_replays,
        rejected_bad_sigs: st.rejected_bad_sigs,
        last_outcome: "RESYNC_ACCEPTED",
    }
}

pub fn test_ratchet_and_linear_lease_consumption() -> bool {
    let st: ResyncNodeState = resync_node_init("node-a", "sess-01", "seed-xyz")
    let rt1: str = ratchet_step_digest(st.ratchet_digest_hex, 1, "post-crash")
    let lease: LeaseToken = issue_lease("sess-01", 1, rt1)
    let receipt: str = consume_lease(lease)
    return !ct_eq(st.ratchet_digest_hex, rt1) && str_len(receipt) == 64
}

pub fn test_resync_challenge_digest_is_deterministic() -> bool {
    let st: ResyncNodeState = resync_node_init("node-a", "sess-01", "seed-xyz")
    let rt1: str = ratchet_step_digest(st.ratchet_digest_hex, 1, "crash-after-lease")
    let c1: ResyncChallenge = resync_make_challenge(st, "nonce-1", rt1)
    let c2: ResyncChallenge = resync_make_challenge(st, "nonce-1", rt1)
    let c3: ResyncChallenge = resync_make_challenge(st, "nonce-2", rt1)
    return c1.challenge_epoch == 1 && ct_eq(c1.challenge_digest_hex, c2.challenge_digest_hex) && !ct_eq(c1.nonce_hex, c3.nonce_hex)
}
