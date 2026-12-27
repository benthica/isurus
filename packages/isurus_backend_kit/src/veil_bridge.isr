mod veil_bridge

// Zero-.env Ephemeral Secret Broker Bridge (Veil pattern):
// Single-use nonce-bound linear SecretLease with replay/revocation ledger
// and realistic zero-oracle Honey Decoy fallback + Canary alert counter.

pub struct LeaseEnvelope {
    lease_id: str,
    secret_name: str,
    nonce_hex: str,
    expires_at_s: i64,
    digest_hex: str,
}

pub linear struct SecretLease {
    envelope: LeaseEnvelope,
    credential: secret[str],
}

pub struct VeilBrokerState {
    master_key: secret[str],
    consumed_nonces: str,
    revoked_leases: str,
    leases_verified: i64,
    canary_alerts: i64,
}

pub struct LeaseVerifyOutcome {
    accepted: bool,
    reason: str,
    canary_triggered: bool,
    decoy_sample: str,
    broker: VeilBrokerState,
}

pub fn new_veil_broker(master_key: secret[str]) -> VeilBrokerState {
    return VeilBrokerState {
        master_key: master_key,
        consumed_nonces: "|",
        revoked_leases: "|",
        leases_verified: 0,
        canary_alerts: 0,
    }
}

fn compute_lease_digest(master_key: secret[str], lease_id: str, secret_name: str, nonce_hex: str, expires_at_s: i64) -> str {
    let mk: str = declassify(master_key)
    let body: str = str_concat(
        mk,
        str_concat(
            "|veil-bridge-v1|",
            str_concat(
                lease_id,
                str_concat("|", str_concat(secret_name, str_concat("|", str_concat(nonce_hex, str_concat("|", i64_to_str(expires_at_s)))))),
            ),
        ),
    )
    return crypto_bytes_to_hex(crypto_blake2b(body))
}

fn realistic_honey_decoy(secret_name: str, seed: str) -> str {
    let h: str = crypto_bytes_to_hex(crypto_blake2b(str_concat(secret_name, seed)))
    if str_contains(secret_name, "db") || str_contains(secret_name, "pg") {
        return str_concat("postgres://app_svc:pg_", str_concat(str_slice(h, 0, 20), "@db-prod.internal:5432/app?sslmode=require"))
    }
    return str_concat("sk-proj-", str_slice(h, 0, 32))
}

pub fn issue_ephemeral_lease(
    broker: VeilBrokerState,
    lease_id: str,
    secret_name: str,
    nonce_hex: str,
    expires_at_s: i64,
    credential: secret[str],
) -> SecretLease {
    let dig: str = compute_lease_digest(broker.master_key, lease_id, secret_name, nonce_hex, expires_at_s)
    return SecretLease {
        envelope: LeaseEnvelope {
            lease_id: lease_id,
            secret_name: secret_name,
            nonce_hex: nonce_hex,
            expires_at_s: expires_at_s,
            digest_hex: dig,
        },
        credential: credential,
    }
}

pub fn revoke_ephemeral_lease(broker: VeilBrokerState, lease_id: str) -> VeilBrokerState {
    let marker: str = str_concat("|", str_concat(lease_id, "|"))
    let next_rev: str = if str_contains(broker.revoked_leases, marker) {
        broker.revoked_leases
    } else {
        str_concat(broker.revoked_leases, str_concat(lease_id, "|"))
    }
    return VeilBrokerState {
        master_key: broker.master_key,
        consumed_nonces: broker.consumed_nonces,
        revoked_leases: next_rev,
        leases_verified: broker.leases_verified,
        canary_alerts: broker.canary_alerts,
    }
}

pub fn consume_ephemeral_lease(
    broker: VeilBrokerState,
    lease: SecretLease,
    now_s: i64,
) -> LeaseVerifyOutcome {
    let env: LeaseEnvelope = lease.envelope
    let expected: str = compute_lease_digest(broker.master_key, env.lease_id, env.secret_name, env.nonce_hex, env.expires_at_s)
    let digest_ok: bool = ct_eq(env.digest_hex, expected)
    let nonce_marker: str = str_concat("|", str_concat(env.nonce_hex, "|"))
    let rev_marker: str = str_concat("|", str_concat(env.lease_id, "|"))

    if !digest_ok || str_contains(broker.revoked_leases, rev_marker) || str_contains(broker.consumed_nonces, nonce_marker) || now_s > env.expires_at_s {
        let reason: str = if !digest_ok {
            "forged_lease_digest"
        } else if str_contains(broker.revoked_leases, rev_marker) {
            "revoked_lease"
        } else if str_contains(broker.consumed_nonces, nonce_marker) {
            "replayed_nonce"
        } else {
            "expired_lease"
        }
        let next_broker: VeilBrokerState = VeilBrokerState {
            master_key: broker.master_key,
            consumed_nonces: broker.consumed_nonces,
            revoked_leases: broker.revoked_leases,
            leases_verified: broker.leases_verified,
            canary_alerts: broker.canary_alerts + 1,
        }
        return LeaseVerifyOutcome {
            accepted: false,
            reason: reason,
            canary_triggered: true,
            decoy_sample: realistic_honey_decoy(env.secret_name, env.nonce_hex),
            broker: next_broker,
        }
    }

    let next_broker: VeilBrokerState = VeilBrokerState {
        master_key: broker.master_key,
        consumed_nonces: str_concat(broker.consumed_nonces, str_concat(env.nonce_hex, "|")),
        revoked_leases: broker.revoked_leases,
        leases_verified: broker.leases_verified + 1,
        canary_alerts: broker.canary_alerts,
    }
    return LeaseVerifyOutcome {
        accepted: true,
        reason: "ok",
        canary_triggered: false,
        decoy_sample: "",
        broker: next_broker,
    }
}
