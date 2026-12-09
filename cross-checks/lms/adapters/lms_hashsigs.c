/* E9 adapter for the hash-sigs reference implementation (github.com/cisco/hash-sigs), HSS verification.
 * hss_validate_signature() takes no public-key length: it reads 4 + 24 + m bytes, m from the LMS typecode. Keys of
 * any other length cannot be passed through this interface: "na".
 * Built twice: against master (RFC 8554 sets only; compiled with -DONLY_RFC8554, top-level keys of RFC 9858 sets are
 * "na") and against branch 192 (RFC 8554 and RFC 9858 sets).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#include <stdbool.h>
#include <stddef.h>
#include "hss_verify.h"
#include "lines.h"

static size_t m_of(unsigned long t)
{
    if ((t >= 5 && t <= 9) || (t >= 15 && t <= 19))
        return 32;
    if ((t >= 10 && t <= 14) || (t >= 20 && t <= 24))
        return 24;
    return 0;
}

int main(int argc, char **argv)
{
    FILE *f = fopen(argv[1], "r");
    vec_t v;
    if (f == NULL)
        return 2;
    while (read_vec(f, &v)) {
        unsigned long lt = v.pklen >= 12 ? be32(v.pk + 4) : 0, ot = v.pklen >= 12 ? be32(v.pk + 8) : 0;
        size_t m = m_of(lt);
#ifdef ONLY_RFC8554
        /* master implements only the RFC 8554 sets: a top-level key of an RFC 9858 set cannot be tried. Undefined
         * typecodes are passed through: master must reject them like any verifier. */
        if ((lt >= 10 && lt <= 24) || (ot >= 5 && ot <= 16)) {
            printf("%s na:params\n", v.id);
            goto next;
        }
#endif
        if (m == 0 ? v.pklen < 12 : v.pklen != 4 + 24 + m) {
            printf("%s na:pklen\n", v.id);
        } else {
            unsigned char *pk = (unsigned char *)calloc(4 + 24 + 32, 1);
            memcpy(pk, v.pk, v.pklen);       /* unknown types: hash-sigs stops after the typecodes */
            bool ok = hss_validate_signature(pk, v.msg, v.msglen, v.sig, v.siglen, NULL);
            printf("%s %s\n", v.id, ok ? "valid" : "invalid");
            free(pk);
        }
#ifdef ONLY_RFC8554
    next:
#endif
        fflush(stdout);
        free_vec(&v);
    }
    return 0;
}
