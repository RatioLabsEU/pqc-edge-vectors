/* Family E7: HashML-DSA in SymCrypt (SymCryptHashMlDsaVerify), for hashmldsa_core.h.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#include <sys/random.h>
#include "symcrypt.h"
#include "hashmldsa_core.h"

SYMCRYPT_ENVIRONMENT_POSIX_USERMODE

PVOID SYMCRYPT_CALL SymCryptCallbackAlloc(SIZE_T n)
{
    void* p = NULL;
    return posix_memalign(&p, SYMCRYPT_ASYM_ALIGN_VALUE, n) == 0 ? p : NULL;
}
VOID SYMCRYPT_CALL SymCryptCallbackFree(PVOID p) { free(p); }
SYMCRYPT_ERROR SYMCRYPT_CALL SymCryptCallbackRandom(PBYTE b, SIZE_T n)
{
    return getrandom(b, n, 0) == (ssize_t)n ? SYMCRYPT_NO_ERROR : SYMCRYPT_EXTERNAL_FAILURE;
}
PVOID SYMCRYPT_CALL SymCryptCallbackAllocateMutexFastInproc(void) { return malloc(1); }
VOID SYMCRYPT_CALL SymCryptCallbackFreeMutexFastInproc(PVOID p) { free(p); }
VOID SYMCRYPT_CALL SymCryptCallbackAcquireMutexFastInproc(PVOID p) { (void)p; }
VOID SYMCRYPT_CALL SymCryptCallbackReleaseMutexFastInproc(PVOID p) { (void)p; }

const char* lib_name(void) { return "SymCrypt"; }
void lib_init(void) { SymCryptInit(); }

static int hash_type(const char* h)
{
    static const struct { const char* n; int t; } T[] = {
        {"SHA2-224", SYMCRYPT_PQDSA_HASH_ID_SHA224}, {"SHA2-256", SYMCRYPT_PQDSA_HASH_ID_SHA256},
        {"SHA2-384", SYMCRYPT_PQDSA_HASH_ID_SHA384}, {"SHA2-512", SYMCRYPT_PQDSA_HASH_ID_SHA512},
        {"SHA2-512/224", SYMCRYPT_PQDSA_HASH_ID_SHA512_224}, {"SHA2-512/256", SYMCRYPT_PQDSA_HASH_ID_SHA512_256},
        {"SHA3-224", SYMCRYPT_PQDSA_HASH_ID_SHA3_224}, {"SHA3-256", SYMCRYPT_PQDSA_HASH_ID_SHA3_256},
        {"SHA3-384", SYMCRYPT_PQDSA_HASH_ID_SHA3_384}, {"SHA3-512", SYMCRYPT_PQDSA_HASH_ID_SHA3_512},
        {"SHAKE-128", SYMCRYPT_PQDSA_HASH_ID_SHAKE128}, {"SHAKE-256", SYMCRYPT_PQDSA_HASH_ID_SHAKE256}};
    size_t i;
    for (i = 0; i < sizeof(T) / sizeof(T[0]); i++)
        if (strcmp(T[i].n, h) == 0) return T[i].t;
    return -1;
}

int lib_verify(int p, const char* hash, const uint8_t* pk, size_t npk, const uint8_t* ph, size_t nph,
               const uint8_t* ctx, size_t nctx, const uint8_t* sig, size_t nsig)
{
    SYMCRYPT_MLDSA_PARAMS par = p == 44 ? SYMCRYPT_MLDSA_PARAMS_MLDSA44
                              : p == 65 ? SYMCRYPT_MLDSA_PARAMS_MLDSA65 : SYMCRYPT_MLDSA_PARAMS_MLDSA87;
    PSYMCRYPT_MLDSAKEY k;
    SYMCRYPT_ERROR e;
    int t = hash_type(hash);

    if (t < 0) return NO_INTERFACE;
    k = SymCryptMlDsakeyAllocate(par);
    if (k == NULL) return REFUSES;
    e = SymCryptMlDsakeySetValue(pk, npk, SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY, 0, k);
    if (e == SYMCRYPT_NO_ERROR)
        e = SymCryptHashMlDsaVerify(k, (SYMCRYPT_PQDSA_HASH_ID)t, ph, nph, ctx, nctx, sig, nsig, 0);
    SymCryptMlDsakeyFree(k);
    if (e == SYMCRYPT_NO_ERROR) return 1;
    return e == SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE ? 0 : REFUSES;
}
