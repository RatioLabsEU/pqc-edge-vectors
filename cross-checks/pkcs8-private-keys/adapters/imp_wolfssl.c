/* Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
/* E5 · wolfSSL. ML-DSA: wc_MlDsaKey_PrivateKeyDecode with the level set first, the whole input consumed.
 * Public key: wc_MlDsaKey_ExportPubRaw. Use: wc_MlDsaKey_SignCtx with an empty context, and
 * wc_MlDsaKey_VerifyCtx on a separate key made with wc_MlDsaKey_ImportPubRaw. wolfSSL returns 0 on success;
 * VerifyCtx also sets res = 1 for a valid signature.
 * ML-KEM: this release has no PKCS #8 decoder for ML-KEM (only wc_MlKemKey_DecodePrivateKey on the raw
 * decapsulation key), so ML-KEM vectors are reported as not offered. */
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/random.h>
#include "common.h"

static int level_of(const char* ps)
{
    return !strcmp(ps, "ML-DSA-44") ? 2 : !strcmp(ps, "ML-DSA-65") ? 3 : !strcmp(ps, "ML-DSA-87") ? 5 : 0;
}

static WC_RNG rng;
static int rng_ready;

int e5_import(const char* ps, const unsigned char* der, size_t n, void** key)
{
    wc_MlDsaKey* k;
    word32 idx = 0;
    int level = level_of(ps);
    if (!level) return E5_UNSUPPORTED;
    k = (wc_MlDsaKey*)calloc(1, sizeof(*k));
    if (!k || wc_MlDsaKey_Init(k, NULL, INVALID_DEVID) != 0) { free(k); return E5_REFUSED; }
    if (wc_MlDsaKey_SetParams(k, (byte)level) == 0 &&
        wc_MlDsaKey_PrivateKeyDecode(k, der, (word32)n, &idx) == 0 && idx == (word32)n) {
        *key = k;
        return E5_LOADED;
    }
    wc_MlDsaKey_Free(k);
    free(k);
    return E5_REFUSED;
}

int e5_public(const char* ps, void* key, unsigned char* pub, size_t* npub)
{
    word32 np = (word32)*npub;
    (void)ps;
    if (wc_MlDsaKey_ExportPubRaw((wc_MlDsaKey*)key, pub, &np) != 0) return 0;
    *npub = np;
    return 1;
}

int e5_kem_roundtrip(const char* ps, void* key, const unsigned char* pk, size_t npk)
{
    (void)ps; (void)key; (void)pk; (void)npk;
    return E5_USE_ENCFAIL;              /* never called: ML-KEM is not offered */
}

int e5_sign(const char* ps, void* key, const unsigned char* msg, size_t nmsg, unsigned char* sig, size_t* nsig)
{
    word32 ns = (word32)*nsig;
    (void)ps;
    if (!rng_ready) { if (wc_InitRng(&rng) != 0) return 0; rng_ready = 1; }
    if (wc_MlDsaKey_SignCtx((wc_MlDsaKey*)key, NULL, 0, sig, &ns, msg, (word32)nmsg, &rng) != 0) return 0;
    *nsig = ns;
    return 1;
}

int e5_verify(const char* ps, const unsigned char* pk, size_t npk, const unsigned char* msg, size_t nmsg,
              const unsigned char* sig, size_t nsig)
{
    wc_MlDsaKey k;
    int res = 0, r;
    if (wc_MlDsaKey_Init(&k, NULL, INVALID_DEVID) != 0) return -1;
    if (wc_MlDsaKey_SetParams(&k, (byte)level_of(ps)) != 0 || wc_MlDsaKey_ImportPubRaw(&k, pk, (word32)npk) != 0) {
        wc_MlDsaKey_Free(&k);
        return -1;
    }
    r = wc_MlDsaKey_VerifyCtx(&k, sig, (word32)nsig, NULL, 0, msg, (word32)nmsg, &res);
    wc_MlDsaKey_Free(&k);
    return r == 0 && res == 1;
}

void e5_free(void* key)
{
    wc_MlDsaKey_Free((wc_MlDsaKey*)key);
    free(key);
}
