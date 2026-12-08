/* One positive example per C/C++ rule (see tests/rule_fixtures.rs). */
#include <openssl/evp.h>
#include <mbedtls/ecdh.h>
#include <gcrypt.h>
#include <CommonCrypto/CommonCryptor.h>

void all(void) {
    RSA_public_encrypt(len, from, to, rsa, RSA_PKCS1_OAEP_PADDING);
    RSA_sign(NID_sha256, m, m_len, sigret, &siglen, rsa);
    EVP_PKEY_CTX *dhx = EVP_PKEY_CTX_new_id(EVP_PKEY_DHX, NULL);
    ECDSA_do_sign(dgst, dgst_len, eckey);
    ECDH_compute_key(out, outlen, pub, eckey, NULL);
    DH_generate_key(dh);
    DSA_generate_key(dsa);
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    const SSL_METHOD *m = TLSv1_1_client_method();
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    mbedtls_rsa_gen_key(&rsa, f_rng, p_rng, 2048, 65537);
    mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    mbedtls_ecdh_compute_shared(&grp, &z, &qp, &d, f_rng, p_rng);
    wc_MakeRsaKey(&key, 2048, 65537, &rng);
    wc_ecc_make_key(&rng, 32, &ecc);
    wc_MlKemKey_Init(&kem, WC_ML_KEM_768, NULL, INVALID_DEVID);
    gcry_sexp_build(&parms, NULL, "(genkey (elg (nbits 4:2048)))");
    CryptoPP::RSAES_OAEP_SHA_Encryptor enc(pub);
    CCCrypt(kCCEncrypt, kCCAlgorithm3DES, 0, key, 24, iv, in, inLen, out, outLen, &moved);
    CFTypeRef type = kSecAttrKeyTypeECSECPrimeRandom;
}
