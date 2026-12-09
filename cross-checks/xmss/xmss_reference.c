/* E15 adapter for the reference implementation of the authors of RFC 8391 (github.com/XMSS/xmss-reference):
 * xmss_sign_open and xmssmt_sign_open. They take the parameter set from the OID in the first four bytes of the key and
 * the signature followed by the message. This adapter is given only vectors whose key has the OID of the set under
 * test and whose signature has the length of that set (run_xmss.sh selects them); it says na:shape for any other.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include "params.h"
#include "xmss.h"
#include "xmss_lines.h"

int main(int argc, char **argv)
{
    FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
    xvec_t v;
    if (f == NULL)
        return 2;
    while (read_xvec(f, &v)) {
        xmss_params p;
        uint32_t oid = v.pklen >= 4 ? ((uint32_t)v.pk[0] << 24) | ((uint32_t)v.pk[1] << 16) | ((uint32_t)v.pk[2] << 8) | v.pk[3] : 0;
        int known = v.pklen >= 4 && (v.mt ? xmssmt_parse_oid(&p, oid) : xmss_parse_oid(&p, oid)) == 0;
        if (!known || oid != (uint32_t)v.oid || v.pklen != 4 + p.pk_bytes || v.siglen != p.sig_bytes) {
            printf("%s na:shape\n", v.id);
        } else {
            unsigned long long smlen = v.siglen + v.msglen, mlen = 0;
            unsigned char *sm = (unsigned char *)malloc(smlen), *m = (unsigned char *)malloc(smlen);
            memcpy(sm, v.sig, v.siglen);
            if (v.msglen) memcpy(sm + v.siglen, v.msg, v.msglen);
            int r = v.mt ? xmssmt_sign_open(m, &mlen, sm, smlen, v.pk) : xmss_sign_open(m, &mlen, sm, smlen, v.pk);
            printf("%s %s\n", v.id, r == 0 ? "valid" : "invalid");
            free(sm); free(m);
        }
        fflush(stdout);
        free_xvec(&v);
    }
    return 0;
}
