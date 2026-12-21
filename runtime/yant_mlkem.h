/* Included after codegen's fixed-width bytes, secret, and result types. */

static inline yant_struct_MlKem768KeyPair yant_crypto_mlkem768_keygen(void) {
    uint8_t coins[64];
    yant_struct_MlKem768KeyPair result;
    yant_csprng_fill(coins, sizeof(coins));
    int status = yant_mlkem_native_keypair_derand(
        result.public_key.data, result.private_key.value.data, coins);
    yant_zeroize(coins, sizeof(coins));
    if (status != 0) {
        yant_zeroize(&result, sizeof(result));
        fputs("YANT ML-KEM KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    return result;
}

static inline yant_res_MlKem768Encapsulation_str
yant_crypto_mlkem768_encapsulate(yant_bytes_1184 public_key) {
    uint8_t coins[32];
    yant_res_MlKem768Encapsulation_str result = {0};
    yant_csprng_fill(coins, sizeof(coins));
    int status = yant_mlkem_native_enc_derand(
        result.data.ok.ciphertext.data, result.data.ok.shared_secret.value.data,
        public_key.data, coins);
    yant_zeroize(coins, sizeof(coins));
    if (status != 0) {
        yant_zeroize(&result, sizeof(result));
        result.data.err = "invalid ML-KEM encapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline yant_res_secret_bytes_32_str yant_crypto_mlkem768_decapsulate(
    yant_secret_bytes_2400 private_key, yant_bytes_1088 ciphertext) {
    yant_res_secret_bytes_32_str result = {0};
    int status = yant_mlkem_native_dec(
        result.data.ok.value.data, ciphertext.data, private_key.value.data);
    yant_zeroize(&private_key, sizeof(private_key));
    if (status != 0) {
        yant_zeroize(&result, sizeof(result));
        result.data.err = "invalid ML-KEM decapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}
