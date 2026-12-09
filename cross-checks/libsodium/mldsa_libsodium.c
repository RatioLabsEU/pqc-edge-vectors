/* libsodium adapter for mldsa_harness.h (tests/c-libraries of pqc-field-notes). ML-DSA-44 only: it is the only
 * parameter set libsodium has (crypto_pqsign_mldsa44.h, added to its main branch on 06-12-2026, not yet in a release).
 *
 * crypto_pqsign_mldsa44_verify_detached_ctx returns 0 when the signature verifies. The key and the signature are
 * arrays of fixed size, so one of another length cannot be passed: -1 (no interface), not counted as a vector.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sodium.h>
#include "mldsa_harness.h"

const char* lib_name(void)
{
    static char n[80];
    snprintf(n, sizeof(n), "libsodium %s%s", sodium_version_string(), getenv("LS_NAME") ? getenv("LS_NAME") : "");
    return n;
}
void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    if (sodium_init() < 0) { printf("sodium_init failed\n"); exit(2); }
}
int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx,
               size_t nctx, const uint8_t* sig, size_t nsig)
{
    if (p != 44) return -1;
    if (npk != crypto_pqsign_mldsa44_PUBLICKEYBYTES || nsig != crypto_pqsign_mldsa44_BYTES) return -1;
    return crypto_pqsign_mldsa44_verify_detached_ctx(sig, msg, nmsg, ctx, nctx, pk) == 0;
}
