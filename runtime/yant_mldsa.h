/* Included after codegen's fixed-width bytes, secret, and result types. */

static inline yant_struct_MlDsa65KeyPair yant_crypto_mldsa65_keygen(void) {
    uint8_t seed[32];
    yant_struct_MlDsa65KeyPair result;
    yant_csprng_fill(seed, sizeof(seed));
    int status = yant_mldsa_native_keypair_internal(
        result.public_key.data, result.private_key.value.data, seed);
    yant_zeroize(seed, sizeof(seed));
    if (status != 0) {
        yant_zeroize(&result, sizeof(result));
        fputs("YANT ML-DSA-65 KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    return result;
}

static inline yant_res_bytes_3309_str yant_crypto_mldsa65_sign(
    yant_secret_bytes_4032 private_key, const char *msg) {
    uint8_t rnd[32];
    uint8_t pre[2] = {0, 0};
    yant_res_bytes_3309_str result = {0};
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    yant_csprng_fill(rnd, sizeof(rnd));
    int status = yant_mldsa_native_signature_internal(
        result.data.ok.data, m, mlen, pre, sizeof(pre), rnd,
        private_key.value.data, 0);
    yant_zeroize(rnd, sizeof(rnd));
    yant_zeroize(&private_key, sizeof(private_key));
    if (status != 0) {
        yant_zeroize(&result, sizeof(result));
        result.data.err = "ML-DSA-65 signing failed";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline bool yant_crypto_mldsa65_verify(
    yant_bytes_1952 public_key, const char *msg, yant_bytes_3309 sig) {
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    return yant_mldsa_native_verify(sig.data, m, mlen, NULL, 0,
                                   public_key.data) == 0;
}
