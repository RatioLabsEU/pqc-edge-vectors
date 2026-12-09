/* E9 adapter for OpenSSL (>= 3.6; built here from master), which implements LMS verification only (no HSS).
 * OpenSSL takes the raw LMS public key and the raw LMS signature. A vector is passed to it only when the HSS key
 * says L = 1 and the HSS signature starts with Nspk = 0; the 4-byte prefixes are removed. Any other vector tests
 * the HSS layer, which OpenSSL does not have: "na".
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "lines.h"

static EVP_PKEY *load(const unsigned char *pub, size_t len)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "LMS", NULL);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub, len);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1
        || EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int main(int argc, char **argv)
{
    FILE *f = fopen(argv[1], "r");
    vec_t v;
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "LMS", NULL);
    if (f == NULL || alg == NULL)
        return 2;
    while (read_vec(f, &v)) {
        if (v.pklen < 4 || be32(v.pk) != 1 || v.siglen < 4 || be32(v.sig) != 0) {
            printf("%s na:hss\n", v.id);
        } else {
            EVP_PKEY *key = load(v.pk + 4, v.pklen - 4);
            if (key == NULL) {
                printf("%s keyreject\n", v.id);
            } else {
                EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
                int r = ctx != NULL && EVP_PKEY_verify_message_init(ctx, alg, NULL) == 1
                    && EVP_PKEY_verify(ctx, v.sig + 4, v.siglen - 4, v.msg, v.msglen) == 1;
                printf("%s %s\n", v.id, r ? "valid" : "invalid");
                EVP_PKEY_CTX_free(ctx);
                EVP_PKEY_free(key);
            }
        }
        fflush(stdout);
        free_vec(&v);
    }
    EVP_SIGNATURE_free(alg);
    return 0;
}
