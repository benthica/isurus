/* Included after isurus_hybrid_sig_core.h and codegen's fixed-width types. */

static inline isurus_struct_HybridSigKeyPair isurus_crypto_hybrid_sig_keygen(void) {
    uint8_t ed_seed[32];
    uint8_t ml_seed[32];
    isurus_struct_HybridSigKeyPair result;
    isurus_csprng_fill(ed_seed, sizeof(ed_seed));
    isurus_csprng_fill(ml_seed, sizeof(ml_seed));
    int status = isurus_hybrid_sig_keypair_derand(
        result.public_key.data, result.private_key.value.data, ed_seed, ml_seed);
    isurus_zeroize(ed_seed, sizeof(ed_seed));
    isurus_zeroize(ml_seed, sizeof(ml_seed));
    if (status != ISURUS_HYBRID_SIG_OK) {
        isurus_zeroize(&result, sizeof(result));
        fputs("ISURUS HYBRID ED25519+ML-DSA-65 KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    return result;
}

static inline isurus_res_bytes_3381_str isurus_crypto_hybrid_sig_sign(
    isurus_secret_bytes_4064 private_key, const char *msg) {
    uint8_t rnd[32];
    isurus_res_bytes_3381_str result = {0};
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    isurus_csprng_fill(rnd, sizeof(rnd));
    int status = isurus_hybrid_sig_sign_internal(
        result.data.ok.data, m, mlen, private_key.value.data, rnd);
    isurus_zeroize(rnd, sizeof(rnd));
    isurus_zeroize(&private_key, sizeof(private_key));
    if (status != ISURUS_HYBRID_SIG_OK) {
        isurus_zeroize(&result, sizeof(result));
        result.data.err = "hybrid Ed25519+ML-DSA-65 signing failed";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline bool isurus_crypto_hybrid_sig_verify(
    isurus_bytes_1984 public_key, const char *msg, isurus_bytes_3381 sig) {
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    return isurus_hybrid_sig_verify_bytes(
               sig.data, sizeof(sig.data), m, mlen,
               public_key.data, sizeof(public_key.data)) == ISURUS_HYBRID_SIG_OK;
}
