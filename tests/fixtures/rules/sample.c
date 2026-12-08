#include <openssl/rsa.h>
#include <sodium.h>
#include <oqs/oqs.h>

void f(void) {
    RSA_generate_key_ex(rsa, 2048, e, NULL);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    const EVP_MD *m = EVP_sha1();
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
    SSL_CTX_set1_groups_list(ctx2, "X25519MLKEM768:X25519");
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    crypto_box_keypair(pk, sk);
    crypto_sign_keypair(pk, sk);
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    CC_MD5(data, len, out);
}
