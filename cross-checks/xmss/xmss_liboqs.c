/* E15 adapter for liboqs (OQS_SIG_STFL_verify). The algorithm is chosen by the name of the parameter set under test.
 * The public key is passed as a pointer without a length: a key of another length cannot be given (na:pklen). The
 * signature is passed with its length. With XMSS_TRACE set, the id of each vector is written to stderr before it runs,
 * so that a report of a memory checker can be matched to its vector.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <oqs/oqs.h>
#include "xmss_lines.h"

int main(int argc, char **argv)
{
    FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
    xvec_t v;
    if (f == NULL)
        return 2;
    OQS_init();
    while (read_xvec(f, &v)) {
        OQS_SIG_STFL *s = OQS_SIG_STFL_new(v.set);
        if (getenv("XMSS_TRACE") != NULL) { fprintf(stderr, "VEC %s\n", v.id); fflush(stderr); }  /* for a memory checker */
        if (s == NULL) {
            printf("%s na:set\n", v.id);
        } else {
            if (v.pklen != s->length_public_key)
                printf("%s na:pklen\n", v.id);
            else
                printf("%s %s\n", v.id, OQS_SIG_STFL_verify(s, v.msg, v.msglen, v.sig, v.siglen, v.pk) == OQS_SUCCESS ? "valid" : "invalid");
            OQS_SIG_STFL_free(s);
        }
        fflush(stdout);
        free_xvec(&v);
    }
    return 0;
}
