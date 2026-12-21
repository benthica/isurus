/* Included after the X-Wing primitives and codegen's fixed-width types. */

static inline yant_struct_XWingKeyPair yant_crypto_xwing_keygen(void) {
    yant_struct_XWingKeyPair result;
    yant_csprng_fill(result.private_key.value.data, sizeof(result.private_key.value.data));
    yant_xwing_keygen_derand(result.public_key.data, result.private_key.value.data);
    return result;
}

static inline yant_res_XWingEncapsulation_str
yant_crypto_xwing_encapsulate(yant_bytes_1216 public_key) {
    uint8_t seed[64];
    yant_res_XWingEncapsulation_str result = {0};
    yant_csprng_fill(seed, sizeof(seed));
    int status = yant_xwing_encaps_derand(
        result.data.ok.ciphertext.data, result.data.ok.shared_secret.value.data,
        public_key.data, seed);
    yant_zeroize(seed, sizeof(seed));
    if (status != 0) {
        yant_zeroize(&result, sizeof(result));
        result.data.err = "invalid X-Wing encapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline yant_secret_bytes_32 yant_crypto_xwing_decapsulate(
    yant_secret_bytes_32 key, yant_bytes_1120 ciphertext) {
    yant_secret_bytes_32 result;
    yant_xwing_decaps(result.value.data, ciphertext.data, key.value.data);
    yant_zeroize(&key, sizeof(key));
    return result;
}
