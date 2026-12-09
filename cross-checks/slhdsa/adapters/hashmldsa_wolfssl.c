/* Family E7: HashML-DSA in wolfSSL (wc_MlDsaKey_VerifyCtxHash), for hashmldsa_core.h.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "hashmldsa_core.h"

const char* lib_name(void) { return "wolfSSL"; }
void lib_init(void) {}

static int hash_type(const char* h)
{
    static const struct { const char* n; int t; } T[] = {
        {"SHA2-224", WC_HASH_TYPE_SHA224}, {"SHA2-256", WC_HASH_TYPE_SHA256}, {"SHA2-384", WC_HASH_TYPE_SHA384},
        {"SHA2-512", WC_HASH_TYPE_SHA512}, {"SHA2-512/224", WC_HASH_TYPE_SHA512_224},
        {"SHA2-512/256", WC_HASH_TYPE_SHA512_256}, {"SHA3-224", WC_HASH_TYPE_SHA3_224},
        {"SHA3-256", WC_HASH_TYPE_SHA3_256}, {"SHA3-384", WC_HASH_TYPE_SHA3_384}, {"SHA3-512", WC_HASH_TYPE_SHA3_512},
        {"SHAKE-128", WC_HASH_TYPE_SHAKE128}, {"SHAKE-256", WC_HASH_TYPE_SHAKE256}};
    size_t i;
    for (i = 0; i < sizeof(T) / sizeof(T[0]); i++)
        if (strcmp(T[i].n, h) == 0) return T[i].t;
    return -1;
}

int lib_verify(int p, const char* hash, const uint8_t* pk, size_t npk, const uint8_t* ph, size_t nph,
               const uint8_t* ctx, size_t nctx, const uint8_t* sig, size_t nsig)
{
    wc_MlDsaKey key;
    int res = 0, ret, t = hash_type(hash);
    int level = p == 44 ? WC_ML_DSA_44 : p == 65 ? WC_ML_DSA_65 : WC_ML_DSA_87;

    if (t < 0) return NO_INTERFACE;
    if (nctx > 255) return 0; /* ctxLen is a byte */
    if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) return REFUSES;
    ret = wc_MlDsaKey_SetParams(&key, (byte)level);
    if (ret == 0) ret = wc_MlDsaKey_ImportPubRaw(&key, pk, (word32)npk);
    if (ret == 0) ret = wc_MlDsaKey_VerifyCtxHash(&key, sig, (word32)nsig, ctx, (byte)nctx, ph, (word32)nph, t, &res);
    wc_MlDsaKey_Free(&key);
    if (ret == 0) return res == 1;
    return ret == SIG_VERIFY_E ? 0 : REFUSES;
}
