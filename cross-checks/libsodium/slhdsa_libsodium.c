/* libsodium adapter for slhdsa_harness.h (tests/slh-dsa/c of pqc-field-notes). SLH-DSA-SHA2-128s only: it is the only
 * parameter set libsodium has (crypto_pqsign_slhdsa_sha2128s.h, added to its main branch on 07-12-2026, not yet in a
 * release).
 *
 *   - Key generation: crypto_pqsign_slhdsa_sha2128s_seed_keypair with the 3n bytes SK.seed || SK.prf || PK.seed.
 *   - Signing: crypto_pqsign_slhdsa_sha2128s_detached_ctx takes its additional randomness from randombytes_buf and the
 *     public interface does not let us fix it: SIG_RANDOM (the harness verifies the signature with lib_verify).
 *   - Verification: crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx returns 0 when the signature verifies.
 * No internal interface and no HashSLH-DSA. Keys and signatures are arrays of fixed size: another length cannot be
 * passed (no interface).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sodium.h>
#include "slhdsa_harness.h"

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
int lib_supports(const param_set_t* j) { return strcmp(j->name, "SLH-DSA-SHA2-128s") == 0; }

int lib_keygen(const param_set_t* j, const vector_t* v, uint8_t* pk, uint8_t* sk)
{
    if (!lib_supports(j) || v->nseed != crypto_pqsign_slhdsa_sha2128s_SEEDBYTES) return NO_INTERFACE;
    return crypto_pqsign_slhdsa_sha2128s_seed_keypair(pk, sk, v->seed) == 0;
}
int lib_sign(const param_set_t* j, const vector_t* v, uint8_t* sig, size_t* nsig)
{
    unsigned long long n = 0;
    if (!lib_supports(j) || v->internal || v->prehash) return NO_INTERFACE;
    if (v->nsk != crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES) return NO_INTERFACE;
    if (crypto_pqsign_slhdsa_sha2128s_detached_ctx(sig, &n, v->msg, v->nmsg, v->ctx, v->nctx, v->sk) != 0) return 0;
    *nsig = (size_t)n;
    return SIG_RANDOM;
}
int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    if (!lib_supports(j) || v->internal || v->prehash) return NO_INTERFACE;
    if (v->npk != crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES || nsig != crypto_pqsign_slhdsa_sha2128s_BYTES)
        return NO_INTERFACE;
    return crypto_pqsign_slhdsa_sha2128s_verify_detached_ctx(sig, v->msg, v->nmsg, v->ctx, v->nctx, v->pk) == 0;
}
