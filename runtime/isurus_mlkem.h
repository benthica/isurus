/* Included after codegen's fixed-width bytes, secret, and result types. */

static inline isurus_struct_MlKem768KeyPair isurus_crypto_mlkem768_keygen(void) {
    uint8_t coins[64];
    isurus_struct_MlKem768KeyPair result;
    isurus_csprng_fill(coins, sizeof(coins));
    int status = isurus_mlkem_native_keypair_derand(
        result.public_key.data, result.private_key.value.data, coins);
    isurus_zeroize(coins, sizeof(coins));
    if (status != 0) {
        isurus_zeroize(&result, sizeof(result));
        fputs("ISURUS ML-KEM KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    return result;
}

static inline isurus_res_MlKem768Encapsulation_str
isurus_crypto_mlkem768_encapsulate(isurus_bytes_1184 public_key) {
    uint8_t coins[32];
    isurus_res_MlKem768Encapsulation_str result = {0};
    isurus_csprng_fill(coins, sizeof(coins));
    int status = isurus_mlkem_native_enc_derand(
        result.data.ok.ciphertext.data, result.data.ok.shared_secret.value.data,
        public_key.data, coins);
    isurus_zeroize(coins, sizeof(coins));
    if (status != 0) {
        isurus_zeroize(&result, sizeof(result));
        result.data.err = "invalid ML-KEM encapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline isurus_res_secret_bytes_32_str isurus_crypto_mlkem768_decapsulate(
    isurus_secret_bytes_2400 private_key, isurus_bytes_1088 ciphertext) {
    isurus_res_secret_bytes_32_str result = {0};
    int status = isurus_mlkem_native_dec(
        result.data.ok.value.data, ciphertext.data, private_key.value.data);
    isurus_zeroize(&private_key, sizeof(private_key));
    if (status != 0) {
        isurus_zeroize(&result, sizeof(result));
        result.data.err = "invalid ML-KEM decapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}
