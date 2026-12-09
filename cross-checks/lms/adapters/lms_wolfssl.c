/* E9 adapter for wolfSSL's own LMS/HSS implementation (wc_lms.c; --enable-lms=yes,sha256-192,shake256).
 * The raw HSS public key is imported with wc_LmsKey_ImportPubRaw, which derives the parameters from it; an import
 * that fails is reported as "keyreject:<code>". The key is initialised again for every vector.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_lms.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "lines.h"

int main(int argc, char **argv)
{
    FILE *f = fopen(argv[1], "r");
    vec_t v;
    if (f == NULL)
        return 2;
    while (read_vec(f, &v)) {
        LmsKey key;
        int r = wc_LmsKey_Init(&key, NULL, INVALID_DEVID);
        if (r != 0) {
            printf("%s na:init%d\n", v.id, r);
        } else {
            r = wc_LmsKey_ImportPubRaw(&key, v.pk, (word32)v.pklen);
            if (r != 0) {
                printf("%s keyreject:%d\n", v.id, r);
            } else {
                r = wc_LmsKey_Verify(&key, v.sig, (word32)v.siglen, v.msg, (int)v.msglen);
                if (r == 0)
                    printf("%s valid\n", v.id);
                else
                    printf("%s invalid:%d\n", v.id, r);
            }
            wc_LmsKey_Free(&key);
        }
        fflush(stdout);
        free_vec(&v);
    }
    return 0;
}
