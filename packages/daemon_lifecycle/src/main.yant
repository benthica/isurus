mod main

import hot_reload
import graceful_drain
import crash_resync

fn sign_resync_proof(kp: MlDsa65KeyPair, ch: ResyncChallenge) -> res[ResyncProof, str] uses [Crypto.Rng] {
    let payload: str = resync_canonical_payload(
        ch.node_id,
        ch.session_id,
        ch.challenge_epoch,
        ch.nonce_hex,
        ch.ratchet_digest_hex,
        ch.challenge_digest_hex,
    )
    let sig: bytes[3309] = crypto_mldsa65_sign(kp.private_key, payload)?
    return Ok(ResyncProof {
        node_id: ch.node_id,
        session_id: ch.session_id,
        recovery_epoch: ch.challenge_epoch,
        nonce_hex: ch.nonce_hex,
        ratchet_digest_hex: ch.ratchet_digest_hex,
        challenge_digest_hex: ch.challenge_digest_hex,
        sig: sig,
    })
}

fn run_e2e_resync_scenario() -> res[bool, str] uses [Crypto.Rng] {
    let kp: MlDsa65KeyPair = crypto_mldsa65_keygen()
    let other_kp: MlDsa65KeyPair = crypto_mldsa65_keygen()
    let s0: ResyncNodeState = resync_node_init("node-alpha", "sess-prod-42", "vault-seed-99")

    // Step 1: Simulate sonar ratchet step + linear LeaseToken consumption before crash
    let rt1: str = ratchet_step_digest(s0.ratchet_digest_hex, 1, "lease-issue")
    let lease: LeaseToken = issue_lease("sess-prod-42", 1, rt1)
    let _receipt: str = consume_lease(lease)

    // Step 2: Valid signed resync handshake after crash
    let ch1: ResyncChallenge = resync_make_challenge(s0, "nonce-epoch-1", rt1)
    let p1: ResyncProof = sign_resync_proof(kp, ch1)?
    let s1: ResyncNodeState = resync_verify_and_apply(s0, ch1, p1, kp.public_key)

    // Step 3: Replay same nonce -> RESYNC_REPLAY_REJECTED
    let s_replay: ResyncNodeState = resync_verify_and_apply(s1, ch1, p1, kp.public_key)

    // Step 4: Stale epoch with fresh nonce -> RESYNC_REPLAY_REJECTED
    let stale_proof: ResyncProof = ResyncProof {
        node_id: ch1.node_id,
        session_id: ch1.session_id,
        recovery_epoch: 1,
        nonce_hex: crypto_bytes_to_hex(crypto_blake2b("fresh-nonce-stale-epoch")),
        ratchet_digest_hex: ch1.ratchet_digest_hex,
        challenge_digest_hex: ch1.challenge_digest_hex,
        sig: p1.sig,
    }
    let s_stale: ResyncNodeState = resync_verify_and_apply(s1, ch1, stale_proof, kp.public_key)

    // Step 5: Wrong signer key (bad sig) on next epoch -> RESYNC_BAD_SIG
    let rt2: str = ratchet_step_digest(s1.ratchet_digest_hex, 2, "post-recovery")
    let ch2: ResyncChallenge = resync_make_challenge(s1, "nonce-epoch-2", rt2)
    let bad_p2: ResyncProof = sign_resync_proof(other_kp, ch2)?
    let s_bad_sig: ResyncNodeState = resync_verify_and_apply(s1, ch2, bad_p2, kp.public_key)

    return Ok(str_eq(s1.last_outcome, "RESYNC_ACCEPTED")
        && s1.last_epoch == 1
        && s1.resync_count == 1
        && str_eq(s_replay.last_outcome, "RESYNC_REPLAY_REJECTED")
        && s_replay.rejected_replays == 1
        && str_eq(s_stale.last_outcome, "RESYNC_REPLAY_REJECTED")
        && str_eq(s_bad_sig.last_outcome, "RESYNC_BAD_SIG")
        && s_bad_sig.rejected_bad_sigs == 1
        && s_bad_sig.last_epoch == 1)
}

pub fn test_e2e_crash_resync_mldsa65_and_replay_rejection() -> bool uses [Crypto.Rng] {
    match run_e2e_resync_scenario() {
        Ok(ok) => {
            return ok
        }
        Err(_) => {
            return false
        }
    }
}

pub fn main() -> i64 uses [IO, Crypto.Rng] {
    print("=== daemon_lifecycle (Production Hardening Pack 2) ===")

    // 1. Atomic Policy Hot-Reload
    let m0: PolicySnapshotManager = policy_manager_init("api.read,api.write", "admin.drop")
    let m1: PolicySnapshotManager = policy_try_reload(m0, "api.read,api.write,metrics.get", "admin.drop,debug.shell")
    let m_rej: PolicySnapshotManager = policy_try_reload(m1, "api.read,admin.drop", "admin.drop")
    let m_rb: PolicySnapshotManager = policy_rollback(m1)
    print(str_concat("[hot_reload] v2 status=", str_concat(m1.last_status, str_concat(" gen=", i64_to_str(m1.active.generation)))))
    print(str_concat("[hot_reload] invalid status=", str_concat(m_rej.last_status, str_concat(" active_gen=", i64_to_str(m_rej.active.generation)))))
    print(str_concat("[hot_reload] rollback status=", str_concat(m_rb.last_status, str_concat(" active_gen=", i64_to_str(m_rb.active.generation)))))

    // 2. Graceful Drain + WAL Flush
    let d0: DrainState = drain_init(2, 5000)
    let d1: DrainState = drain_on_sigterm(d0)
    let adm: AdmitResult = drain_admit_request(d1)
    let d2: DrainState = drain_complete_request(adm.state, 80)
    let d3: DrainState = drain_complete_request(d2, 120)
    let d4: DrainState = drain_emit_wal_flush(d3)
    let d5: DrainState = drain_finish_wal_flush(d4, true)
    print(str_concat("[graceful_drain] path=", d5.transition_log))
    print(str_concat("[graceful_drain] wal_signal=", d5.wal_flush_signal))
    print(str_concat("[graceful_drain] exit_code=", str_concat(i64_to_str(d5.exit_code), str_concat(" rejected=", i64_to_str(d5.rejected_during_drain)))))

    // 3. Crash Resync (Ratchet + Linear LeaseToken + ML-DSA-65)
    let kp: MlDsa65KeyPair = crypto_mldsa65_keygen()
    let r0: ResyncNodeState = resync_node_init("node-alpha", "sess-prod-42", "vault-seed-99")
    let rt1: str = ratchet_step_digest(r0.ratchet_digest_hex, 1, "post-crash-ratchet")
    let lease: LeaseToken = issue_lease("sess-prod-42", 1, rt1)
    let receipt: str = consume_lease(lease)
    let ch1: ResyncChallenge = resync_make_challenge(r0, "nonce-demo-1", rt1)
    match sign_resync_proof(kp, ch1) {
        Ok(p1) => {
            let r1: ResyncNodeState = resync_verify_and_apply(r0, ch1, p1, kp.public_key)
            let r_rep: ResyncNodeState = resync_verify_and_apply(r1, ch1, p1, kp.public_key)
            print(str_concat("[crash_resync] lease_receipt_prefix=", str_slice(receipt, 0, 16)))
            print(str_concat("[crash_resync] handshake=", str_concat(r1.last_outcome, str_concat(" epoch=", i64_to_str(r1.last_epoch)))))
            print(str_concat("[crash_resync] replay_check=", r_rep.last_outcome))
            return 0
        }
        Err(e) => {
            print(str_concat("[crash_resync] sign error: ", e))
            return 1
        }
    }
}
