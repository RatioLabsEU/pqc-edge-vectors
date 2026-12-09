/* E15 adapter for wolfSSL's own XMSS/XMSS^MT implementation (wc_xmss.c; --enable-xmss).
 * The parameter set under test is set by name (wc_XmssKey_SetParamStr) and the raw public key is imported with
 * wc_XmssKey_ImportPubRaw; an import that fails is "keyreject:<code>". The key is initialised again for every vector.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_xmss.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "xmss_lines.h"

int main(int argc, char **argv)
{
    FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
    xvec_t v;
    if (f == NULL)
        return 2;
    while (read_xvec(f, &v)) {
        XmssKey key;
        int r = wc_XmssKey_Init(&key, NULL, INVALID_DEVID);
        if (r != 0) {
            printf("%s na:init%d\n", v.id, r);
        } else {
            r = wc_XmssKey_SetParamStr(&key, v.set);
            if (r != 0) {
                printf("%s na:param%d\n", v.id, r);
            } else {
                r = wc_XmssKey_ImportPubRaw(&key, v.pk, (word32)v.pklen);
                if (r != 0) {
                    printf("%s keyreject:%d\n", v.id, r);
                } else {
                    r = wc_XmssKey_Verify(&key, v.sig, (word32)v.siglen, v.msg, (int)v.msglen);
                    if (r == 0)
                        printf("%s valid\n", v.id);
                    else
                        printf("%s invalid:%d\n", v.id, r);
                }
            }
            wc_XmssKey_Free(&key);
        }
        fflush(stdout);
        free_xvec(&v);
    }
    return 0;
}
