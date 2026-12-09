/* E8: the OpenSSL "composite" provider (CompositeCrypto/composite-provider). The raw public key is wrapped in a
 * SubjectPublicKeyInfo with the OID of the algorithm and loaded with d2i_PUBKEY; it is verified with EVP_DigestVerify
 * and the context goes in the parameter context-string.
 * Usage: comp_openssl <file written by to_text.py>      (OPENSSL_MODULES points to the directory of composite.so)
 * Output: algorithm|tcId|V, F, K (the key does not load) or N (not supported).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>

static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
static size_t unhex(const char* h, unsigned char* out)
{
    size_t n = strlen(h) / 2, i;
    for (i = 0; i < n; i++) out[i] = (unsigned char)(hexval(h[2 * i]) * 16 + hexval(h[2 * i + 1]));
    return n;
}
static size_t tlv(unsigned char* out, int tag, const unsigned char* body, size_t n)
{
    size_t o = 0;
    out[o++] = (unsigned char)tag;
    if (n < 128) out[o++] = (unsigned char)n;
    else if (n < 256) { out[o++] = 0x81; out[o++] = (unsigned char)n; }
    else { out[o++] = 0x82; out[o++] = (unsigned char)(n >> 8); out[o++] = (unsigned char)n; }
    memmove(out + o, body, n);
    return o + n;
}

int main(int argc, char** argv)
{
    static char line[200000];
    static unsigned char pk[8000], msg[4000], ctx[600], sig[12000], a[9000], b[9000], spki[9000];
    FILE* f = fopen(argv[1], "r");
    OSSL_PROVIDER* def = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER* comp = OSSL_PROVIDER_load(NULL, "composite");
    if (!f || !def || !comp) { fprintf(stderr, "could not load: file %p default %p composite %p\n", (void*)f, (void*)def, (void*)comp); ERR_print_errors_fp(stderr); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char* c[9]; int i; char* p = line;
        for (i = 0; i < 9; i++) { c[i] = p; p = strchr(p, '|'); if (!p) break; *p++ = 0; }
        if (i < 8) continue;
        size_t npk = unhex(c[4], pk), nmsg = unhex(c[5], msg), nctx = unhex(c[6], ctx), nsig = unhex(c[7], sig);
        /* SPKI = SEQ { SEQ { OID 1.3.6.1.5.5.7.6.N }, BIT STRING { 00 || pk } } */
        unsigned char oid[10] = { 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0 };
        oid[9] = (unsigned char)atoi(strrchr(c[1], '.') + 1);
        size_t na = tlv(a, 0x30, oid, 10);
        b[0] = 0; memcpy(b + 1, pk, npk);
        size_t nb = tlv(a + na, 0x03, b, npk + 1);
        size_t nspki = tlv(spki, 0x30, a, na + nb);
        const unsigned char* q = spki;
        EVP_PKEY* key = d2i_PUBKEY(NULL, &q, (long)nspki);
        const char* r = "F";
        if (!key) r = "K";
        else {
            EVP_MD_CTX* md = EVP_MD_CTX_new();
            OSSL_PARAM par[2];
            par[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, nctx);
            par[1] = OSSL_PARAM_construct_end();
            EVP_PKEY_CTX* pctx = NULL;
            /* the context is set after the init, as in the provider's own tests */
            if (EVP_DigestVerifyInit_ex(md, &pctx, NULL, NULL, NULL, key, NULL) != 1) r = "N";
            else if (nctx && EVP_PKEY_CTX_set_params(pctx, par) != 1) r = "F";   /* refuses the context: a rejection */
            else if (EVP_DigestVerify(md, sig, nsig, msg, nmsg) == 1) r = "V";
            EVP_MD_CTX_free(md);
            EVP_PKEY_free(key);
        }
        ERR_clear_error();
        printf("%s|%s|%s\n", c[0], c[2], r);
        fflush(stdout);
    }
    return 0;
}
