/* Included after the X-Wing primitives and codegen's fixed-width types. */

static inline isurus_struct_XWingKeyPair isurus_crypto_xwing_keygen(void) {
    isurus_struct_XWingKeyPair result;
    isurus_csprng_fill(result.private_key.value.data, sizeof(result.private_key.value.data));
    isurus_xwing_keygen_derand(result.public_key.data, result.private_key.value.data);
    return result;
}

static inline isurus_res_XWingEncapsulation_str
isurus_crypto_xwing_encapsulate(isurus_bytes_1216 public_key) {
    uint8_t seed[64];
    isurus_res_XWingEncapsulation_str result = {0};
    isurus_csprng_fill(seed, sizeof(seed));
    int status = isurus_xwing_encaps_derand(
        result.data.ok.ciphertext.data, result.data.ok.shared_secret.value.data,
        public_key.data, seed);
    isurus_zeroize(seed, sizeof(seed));
    if (status != 0) {
        isurus_zeroize(&result, sizeof(result));
        result.data.err = "invalid X-Wing encapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline isurus_secret_bytes_32 isurus_crypto_xwing_decapsulate(
    isurus_secret_bytes_32 key, isurus_bytes_1120 ciphertext) {
    isurus_secret_bytes_32 result;
    isurus_xwing_decaps(result.value.data, ciphertext.data, key.value.data);
    isurus_zeroize(&key, sizeof(key));
    return result;
}
