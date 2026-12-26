mod pqc_real_fips_test

fn flip_first_hex_char(s: str) -> str {
    let first = str_slice(s, 0, 1)
    let rest = str_slice(s, 1, str_len(s))
    if str_eq(first, "0") {
        return str_concat("1", rest)
    }
    return str_concat("0", rest)
}

pub fn test_mldsa65_roundtrip_and_tamper() -> bool uses [Crypto.Rng] {
    let kp = pqc_mldsa_keygen()
    let parts = str_split(kp, ":")
    let pk = parts[0]
    let sk = parts[1]
    if str_len(pk) != 3904 || str_len(sk) != 8064 {
        return false
    }

    let msg = "isurus-fips-204-ml-dsa-65-test-message"
    let sig = pqc_mldsa_sign(sk, msg)
    if str_len(sig) != 6618 {
        return false
    }

    if !pqc_mldsa_verify(pk, msg, sig) {
        return false
    }

    if pqc_mldsa_verify(pk, "isurus-fips-204-ml-dsa-65-tampered-msg", sig) {
        return false
    }

    let bad_sig = flip_first_hex_char(sig)
    if pqc_mldsa_verify(pk, msg, bad_sig) {
        return false
    }

    let kp2 = pqc_mldsa_keygen()
    let parts2 = str_split(kp2, ":")
    let pk2 = parts2[0]
    if pqc_mldsa_verify(pk2, msg, sig) {
        return false
    }

    if pqc_mldsa_verify("deadbeef", msg, sig) {
        return false
    }
    if pqc_mldsa_verify(pk, msg, "deadbeef") {
        return false
    }
    if str_len(pqc_mldsa_sign("deadbeef", msg)) != 0 {
        return false
    }

    return true
}

pub fn test_mlkem768_roundtrip_and_tamper() -> bool uses [Crypto.Rng] {
    let kp = pqc_mlkem_keygen()
    let parts = str_split(kp, ":")
    let pk = parts[0]
    let sk = parts[1]
    if str_len(pk) != 2368 || str_len(sk) != 4800 {
        return false
    }

    let enc = pqc_mlkem_encap(pk)
    let enc_parts = str_split(enc, ":")
    let ct = enc_parts[0]
    let ss_enc = enc_parts[1]
    if str_len(ct) != 2176 || str_len(ss_enc) != 64 {
        return false
    }

    let ss_dec = pqc_mlkem_decap(sk, ct)
    if str_len(ss_dec) != 64 || !str_eq(ss_enc, ss_dec) {
        return false
    }

    let bad_ct = flip_first_hex_char(ct)
    let ss_bad = pqc_mlkem_decap(sk, bad_ct)
    if str_len(ss_bad) != 64 || str_eq(ss_enc, ss_bad) {
        return false
    }

    if str_len(pqc_mlkem_encap("deadbeef")) != 0 {
        return false
    }
    if str_len(pqc_mlkem_decap("deadbeef", ct)) != 0 {
        return false
    }
    if str_len(pqc_mlkem_decap(sk, "deadbeef")) != 0 {
        return false
    }

    return true
}

pub fn test_xwing_roundtrip_and_tamper() -> bool uses [Crypto.Rng] {
    let kp = pqc_xwing_keygen()
    let parts = str_split(kp, ":")
    let pk = parts[0]
    let sk = parts[1]
    if str_len(pk) != 2432 || str_len(sk) != 64 {
        return false
    }

    let enc = pqc_xwing_encap(pk)
    let enc_parts = str_split(enc, ":")
    let ct = enc_parts[0]
    let ss_enc = enc_parts[1]
    if str_len(ct) != 2240 || str_len(ss_enc) != 64 {
        return false
    }

    let ss_dec = pqc_xwing_decap(sk, ct)
    if str_len(ss_dec) != 64 || !str_eq(ss_enc, ss_dec) {
        return false
    }

    let bad_ct = flip_first_hex_char(ct)
    let ss_bad = pqc_xwing_decap(sk, bad_ct)
    if str_len(ss_bad) != 64 || str_eq(ss_enc, ss_bad) {
        return false
    }

    if str_len(pqc_xwing_encap("deadbeef")) != 0 {
        return false
    }
    if str_len(pqc_xwing_decap("deadbeef", ct)) != 0 {
        return false
    }
    if str_len(pqc_xwing_decap(sk, "deadbeef")) != 0 {
        return false
    }

    return true
}

pub fn main() uses [Crypto.Rng] {
    assert(test_mldsa65_roundtrip_and_tamper())
    assert(test_mlkem768_roundtrip_and_tamper())
    assert(test_xwing_roundtrip_and_tamper())
}
