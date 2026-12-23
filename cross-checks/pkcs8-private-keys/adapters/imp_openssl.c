/* Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
/* E5 · OpenSSL (3.5 and later). Import: d2i_PKCS8_PRIV_KEY_INFO + EVP_PKCS82PKEY with the default provider
 * settings. Public key: the "pub" parameter. Use: EVP_PKEY_encapsulate / EVP_PKEY_decapsulate for
 * ML-KEM, EVP_DigestSign / EVP_DigestVerify (no digest, empty context) for ML-DSA. OpenSSL returns 1 on success
 * and 0 or a negative value on failure. */
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include "common.h"

int e5_import(const char* ps, const unsigned char* der, size_t n, void** key)
{
    const unsigned char* p = der;
    PKCS8_PRIV_KEY_INFO* p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)n);
    EVP_PKEY* k = NULL;
    (void)ps;
    if (p8 && p == der + n) k = EVP_PKCS82PKEY(p8);
    PKCS8_PRIV_KEY_INFO_free(p8);
    ERR_clear_error();
    if (!k) return E5_REFUSED;
    if (!EVP_PKEY_is_a(k, ps))              /* loaded as another parameter set: still a load; note it */
        fprintf(stderr, "%s: loaded as %s\n", ps, EVP_PKEY_get0_type_name(k));
    *key = k;
    return E5_LOADED;
}

int e5_public(const char* ps, void* key, unsigned char* pub, size_t* npub)
{
    int r = EVP_PKEY_get_octet_string_param((EVP_PKEY*)key, OSSL_PKEY_PARAM_PUB_KEY, pub, *npub, npub) == 1;
    (void)ps;
    ERR_clear_error();
    return r;
}

static EVP_PKEY* public_from_raw(const char* ps, const unsigned char* pk, size_t npk)
{
    return EVP_PKEY_new_raw_public_key_ex(NULL, ps, NULL, pk, npk);
}

int e5_kem_roundtrip(const char* ps, void* key, const unsigned char* pk, size_t npk)
{
    unsigned char ct[2000], ss1[64], ss2[64];
    size_t nct = sizeof(ct), n1 = sizeof(ss1), n2 = sizeof(ss2);
    int r = E5_USE_ENCFAIL;
    EVP_PKEY* pub = public_from_raw(ps, pk, npk);
    EVP_PKEY_CTX* e = pub ? EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL) : NULL;
    EVP_PKEY_CTX* d = NULL;
    if (e && EVP_PKEY_encapsulate_init(e, NULL) == 1 && EVP_PKEY_encapsulate(e, ct, &nct, ss1, &n1) == 1) {
        d = EVP_PKEY_CTX_new_from_pkey(NULL, (EVP_PKEY*)key, NULL);
        if (d && EVP_PKEY_decapsulate_init(d, NULL) == 1 && EVP_PKEY_decapsulate(d, ss2, &n2, ct, nct) == 1)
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
    int r = m && EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, (EVP_PKEY*)key, NULL) == 1 &&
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
    r = m && EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, pub, NULL) == 1 &&
        EVP_DigestVerify(m, sig, nsig, msg, nmsg) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(pub);
    ERR_clear_error();
    return r;
}

void e5_free(void* key) { EVP_PKEY_free((EVP_PKEY*)key); }
