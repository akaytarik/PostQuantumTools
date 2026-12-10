/* PKCS#11 (HSM / smart card) mechanisms and Windows CNG / CryptoAPI identifiers. */
#include <windows.h>
#include <bcrypt.h>
#include "pkcs11.h"

static CK_MECHANISM gen = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
static CK_MECHANISM sig = {CKM_SHA1_RSA_PKCS, NULL_PTR, 0};
static CK_MECHANISM ec_gen = {CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0};
static CK_MECHANISM ec_sig = {CKM_ECDSA_SHA256, NULL_PTR, 0};
static CK_MECHANISM derive = {CKM_ECDH1_DERIVE, NULL_PTR, 0};
static CK_MECHANISM dsa = {CKM_DSA_SHA1, NULL_PTR, 0};
static CK_MECHANISM dh = {CKM_DH_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
static CK_MECHANISM tdes = {CKM_DES3_CBC, NULL_PTR, 0};
static CK_MECHANISM des = {CKM_DES_ECB, NULL_PTR, 0};
static CK_MECHANISM digest = {CKM_SHA_1, NULL_PTR, 0};
static CK_MECHANISM kem = {CKM_ML_KEM_KEY_PAIR_GEN, NULL_PTR, 0};
static CK_MECHANISM pq_sig = {CKM_HASH_ML_DSA_SHA256, NULL_PTR, 0};

void cng(void) {
    BCRYPT_ALG_HANDLE h;
    BCryptOpenAlgorithmProvider(&h, BCRYPT_RSA_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&h, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&h, BCRYPT_MLKEM_ALGORITHM, NULL, 0);
}

void capi(HCRYPTPROV prov) {
    HCRYPTHASH hash;
    HCRYPTKEY key;
    CryptCreateHash(prov, CALG_MD5, 0, 0, &hash);
    CryptGenKey(prov, CALG_RSA_KEYX, CRYPT_EXPORTABLE, &key);
    CryptGenKey(prov, CALG_DH_EPHEM, 0, &key);
}
