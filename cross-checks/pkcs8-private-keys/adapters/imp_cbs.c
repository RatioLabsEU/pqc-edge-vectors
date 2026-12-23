/* Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
/* E5 · AWS-LC and BoringSSL. Import: EVP_parse_private_key on a CBS, nothing left over.
 * Public key: EVP_PKEY_get_raw_public_key. Use: EVP_PKEY_encapsulate / EVP_PKEY_decapsulate for ML-KEM,
 * EVP_DigestSign / EVP_DigestVerify (no digest) for ML-DSA. Both libraries return 1 on success, 0 on failure.
 * Public keys from raw bytes: EVP_PKEY_kem_new_raw_public_key / EVP_PKEY_pqdsa_new_raw_public_key in AWS-LC,
 * EVP_PKEY_from_raw_public_key in BoringSSL. AWS-LC also defines OPENSSL_IS_BORINGSSL, so test AWS-LC first.
 * BoringSSL is C++: compile this file with -x c++. */
#include <openssl/base.h>
#include <openssl/evp.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include "common.h"

#if defined(OPENSSL_IS_AWSLC)
#include <openssl/nid.h>
static int nid_of(const char* ps)
{
    return !strcmp(ps, "ML-KEM-512") ? NID_MLKEM512 : !strcmp(ps, "ML-KEM-768") ? NID_MLKEM768
         : !strcmp(ps, "ML-KEM-1024") ? NID_MLKEM1024 : !strcmp(ps, "ML-DSA-44") ? NID_MLDSA44
         : !strcmp(ps, "ML-DSA-65") ? NID_MLDSA65 : !strcmp(ps, "ML-DSA-87") ? NID_MLDSA87 : NID_undef;
}
static int offered(const char* ps) { return nid_of(ps) != NID_undef; }
static EVP_PKEY* public_from_raw(const char* ps, const unsigned char* pk, size_t npk)
{
    return strncmp(ps, "ML-KEM", 6) == 0 ? EVP_PKEY_kem_new_raw_public_key(nid_of(ps), pk, npk)
                                         : EVP_PKEY_pqdsa_new_raw_public_key(nid_of(ps), pk, npk);
}
static int encap_init(EVP_PKEY_CTX* c) { (void)c; return 1; }
static int decap_init(EVP_PKEY_CTX* c) { (void)c; return 1; }
#else
static const EVP_PKEY_ALG* alg_of(const char* ps)
{
    return !strcmp(ps, "ML-KEM-768") ? EVP_pkey_ml_kem_768() : !strcmp(ps, "ML-KEM-1024") ? EVP_pkey_ml_kem_1024()
         : !strcmp(ps, "ML-DSA-44") ? EVP_pkey_ml_dsa_44() : !strcmp(ps, "ML-DSA-65") ? EVP_pkey_ml_dsa_65()
         : !strcmp(ps, "ML-DSA-87") ? EVP_pkey_ml_dsa_87() : NULL;
}
static int offered(const char* ps) { return alg_of(ps) != NULL; }
static EVP_PKEY* public_from_raw(const char* ps, const unsigned char* pk, size_t npk)
{
    return EVP_PKEY_from_raw_public_key(alg_of(ps), pk, npk);
}
static int encap_init(EVP_PKEY_CTX* c) { return EVP_PKEY_encapsulate_init(c, NULL); }
static int decap_init(EVP_PKEY_CTX* c) { return EVP_PKEY_decapsulate_init(c, NULL); }
#endif

int e5_import(const char* ps, const unsigned char* der, size_t n, void** key)
{
    CBS cbs;
    EVP_PKEY* k;
    if (!offered(ps)) return E5_UNSUPPORTED;
    CBS_init(&cbs, der, n);
    k = EVP_parse_private_key(&cbs);
    ERR_clear_error();
    if (!k) return E5_REFUSED;
    if (CBS_len(&cbs) != 0) { EVP_PKEY_free(k); return E5_REFUSED; }
    *key = k;
    return E5_LOADED;
}

int e5_public(const char* ps, void* key, unsigned char* pub, size_t* npub)
{
    int r = EVP_PKEY_get_raw_public_key((EVP_PKEY*)key, pub, npub) == 1;
    (void)ps;
    ERR_clear_error();
    return r;
}

int e5_kem_roundtrip(const char* ps, void* key, const unsigned char* pk, size_t npk)
{
    unsigned char ct[2000], ss1[64], ss2[64];
    size_t nct = sizeof(ct), n1 = sizeof(ss1), n2 = sizeof(ss2);
    int r = E5_USE_ENCFAIL;
    EVP_PKEY* pub = public_from_raw(ps, pk, npk);
    EVP_PKEY_CTX* e = pub ? EVP_PKEY_CTX_new(pub, NULL) : NULL;
    EVP_PKEY_CTX* d = NULL;
    if (e && encap_init(e) == 1 && EVP_PKEY_encapsulate(e, ct, &nct, ss1, &n1) == 1) {
        d = EVP_PKEY_CTX_new((EVP_PKEY*)key, NULL);
        if (d && decap_init(d) == 1 && EVP_PKEY_decapsulate(d, ss2, &n2, ct, nct) == 1)
            r = (n1 == n2 && memcmp(ss1, ss2, n1) == 0) ? E5_USE_OK : E5_USE_MISMATCH;
        else
            r = E5_USE_REFUSED;
    }
    EVP_PKEY_CTX_free(d);
    EVP_PKEY_CTX_free(e);
    EVP_PKEY_free(pub);
    ERR_clear_error();
    return r;
}

int e5_sign(const char* ps, void* key, const unsigned char* msg, size_t nmsg, unsigned char* sig, size_t* nsig)
{
    EVP_MD_CTX* m = EVP_MD_CTX_new();
    int r = m && EVP_DigestSignInit(m, NULL, NULL, NULL, (EVP_PKEY*)key) == 1 &&
            EVP_DigestSign(m, sig, nsig, msg, nmsg) == 1;
    (void)ps;
    EVP_MD_CTX_free(m);
    ERR_clear_error();
    return r;
}

int e5_verify(const char* ps, const unsigned char* pk, size_t npk, const unsigned char* msg, size_t nmsg,
              const unsigned char* sig, size_t nsig)
{
    EVP_PKEY* pub = public_from_raw(ps, pk, npk);
    EVP_MD_CTX* m;
    int r;
    if (!pub) { ERR_clear_error(); return -1; }
    m = EVP_MD_CTX_new();
    r = m && EVP_DigestVerifyInit(m, NULL, NULL, NULL, pub) == 1 && EVP_DigestVerify(m, sig, nsig, msg, nmsg) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(pub);
    ERR_clear_error();
    return r;
}

void e5_free(void* key) { EVP_PKEY_free((EVP_PKEY*)key); }
