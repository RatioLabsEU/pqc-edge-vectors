/* Control only: the published liboqs adapter (tests/slh-dsa/c/slhdsa_liboqs.c of RatioLabsEU/pqc-field-notes),
 * unchanged, with one difference: the signature is handed to the library in a heap buffer of exactly its length. The
 * shared harness reads every signature into one static buffer of 70000 bytes, where a read past the end of a short
 * signature stays inside the buffer and a memory checker cannot see it.
 *
 * A control with a defect that liboqs fixed in 0.17.0-rc1 (pull request 2587): run under AddressSanitizer, it shows
 * whether the wrong-length signatures of E1 reach it. It is not a search for memory faults.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include "slhdsa_harness.h"
#define lib_verify lib_verify_published
#include "slhdsa_liboqs.c"
#undef lib_verify

int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    uint8_t* exact = malloc(nsig);
    int r;
    if (nsig) memcpy(exact, sig, nsig);
    if (nsig != j->nsig) { fprintf(stderr, "WRONG-LENGTH tcId=%s nsig=%zu  %s\n", v->tcid, nsig, v->comment); fflush(stderr); }
    r = lib_verify_published(j, v, exact, nsig);
    free(exact);
    return r;
}
