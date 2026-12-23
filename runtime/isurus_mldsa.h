/* Included after codegen's fixed-width bytes, secret, and result types. */

static inline isurus_struct_MlDsa65KeyPair isurus_crypto_mldsa65_keygen(void) {
    uint8_t seed[32];
    isurus_struct_MlDsa65KeyPair result;
    isurus_csprng_fill(seed, sizeof(seed));
    int status = isurus_mldsa_native_keypair_internal(
        result.public_key.data, result.private_key.value.data, seed);
    isurus_zeroize(seed, sizeof(seed));
    if (status != 0) {
        isurus_zeroize(&result, sizeof(result));
        fputs("ISURUS ML-DSA-65 KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    return result;
}

static inline isurus_res_bytes_3309_str isurus_crypto_mldsa65_sign(
    isurus_secret_bytes_4032 private_key, const char *msg) {
    uint8_t rnd[32];
    uint8_t pre[2] = {0, 0};
    isurus_res_bytes_3309_str result = {0};
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    isurus_csprng_fill(rnd, sizeof(rnd));
    int status = isurus_mldsa_native_signature_internal(
        result.data.ok.data, m, mlen, pre, sizeof(pre), rnd,
        private_key.value.data, 0);
    isurus_zeroize(rnd, sizeof(rnd));
    isurus_zeroize(&private_key, sizeof(private_key));
    if (status != 0) {
        isurus_zeroize(&result, sizeof(result));
        result.data.err = "ML-DSA-65 signing failed";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline bool isurus_crypto_mldsa65_verify(
    isurus_bytes_1952 public_key, const char *msg, isurus_bytes_3309 sig) {
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    return isurus_mldsa_native_verify(sig.data, m, mlen, NULL, 0,
                                   public_key.data) == 0;
}
