/* Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
/* E5 · shared loop of the C and C++ adapters. Import of a PKCS #8 private key, then USE of the key.
 *
 * Input: the file written by to_text.py, one vector per line:
 *   parameterSet|tcId|result|pkcs8|pkFromSeed|pkFromExpanded|basePk|controlPk|flags|comment
 *
 * Each adapter defines the functions below. Return conventions are those of this header, not of the library:
 *   e5_import          E5_REFUSED, E5_LOADED (and *key set), or E5_UNSUPPORTED (parameter set not offered)
 *   e5_public          1 if the library gives the public key of the loaded key (pub, *npub set), else 0
 *   e5_kem_roundtrip   encapsulate to pk (an independent public-key object), decapsulate with the loaded key:
 *                      E5_USE_OK (same shared secret), E5_USE_MISMATCH (decapsulation returned another secret),
 *                      E5_USE_REFUSED (decapsulation failed), E5_USE_ENCFAIL (the encapsulation side failed)
 *   e5_sign            1 and the signature, or 0 if signing with the loaded key failed
 *   e5_verify          1 valid, 0 invalid, -1 the public key could not be imported
 *
 * Output, one line per vector:  parameterSet|tcId|IMPORT|ownPublicKeyHex|USE
 *   IMPORT: R refused, P loaded and public key given, L loaded without public key, N parameter set not offered
 *   USE (only when loaded), comma separated:
 *     ML-KEM:  <labels>:<ok|mismatch|refused|encfail>  for each distinct candidate public key
 *     ML-DSA:  sign:<ok|refused>  then  <labels>:<ok|bad|pkfail>  for each distinct candidate public key
 *   Candidate public keys: own (given by the library), seed (pkFromSeed), exp (pkFromExpanded), base (basePk,
 *   only when the vector gives neither) and control (controlPk, only on 'valid' vectors: the negative control,
 *   which must come out mismatch or bad). Equal keys are tested once with joined labels, e.g. own+seed+exp. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define E5_REFUSED 0
#define E5_LOADED 1
#define E5_UNSUPPORTED 3
#define E5_USE_OK 0
#define E5_USE_MISMATCH 1
#define E5_USE_REFUSED 2
#define E5_USE_ENCFAIL 3

#ifdef __cplusplus
extern "C" {
#endif
int e5_import(const char* ps, const unsigned char* der, size_t n, void** key);
int e5_public(const char* ps, void* key, unsigned char* pub, size_t* npub);
int e5_kem_roundtrip(const char* ps, void* key, const unsigned char* pk, size_t npk);
int e5_sign(const char* ps, void* key, const unsigned char* msg, size_t nmsg, unsigned char* sig, size_t* nsig);
int e5_verify(const char* ps, const unsigned char* pk, size_t npk, const unsigned char* msg, size_t nmsg,
              const unsigned char* sig, size_t nsig);
void e5_free(void* key);
#ifdef __cplusplus
}
#endif

static const unsigned char E5_MESSAGE[] = "E5 use test: fixed message";

static int e5_hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

static size_t e5_unhex(const char* h, unsigned char* out)
{
    size_t n = strlen(h) / 2, i;
    for (i = 0; i < n; i++) out[i] = (unsigned char)(e5_hexval(h[2 * i]) * 16 + e5_hexval(h[2 * i + 1]));
    return n;
}

/* Split on '|' keeping empty fields. */
static int e5_split(char* line, char** f, int max)
{
    int n = 0;
    char* p = line;
    f[n++] = p;
    while (*p && n < max) {
        if (*p == '|') { *p = 0; f[n++] = p + 1; }
        else if (*p == '\n' || *p == '\r') *p = 0;
        p++;
    }
    while (*p) { if (*p == '\n' || *p == '\r') *p = 0; p++; }
    return n;
}

struct e5_cand { char label[32]; unsigned char pk[3000]; size_t n; };

static int e5_add_cand(struct e5_cand* c, int nc, const char* label, const unsigned char* pk, size_t n)
{
    int i;
    if (n == 0 || n > sizeof(c[0].pk)) return nc;
    for (i = 0; i < nc; i++)
        if (c[i].n == n && memcmp(c[i].pk, pk, n) == 0) {
            strcat(c[i].label, "+");
            strcat(c[i].label, label);
            return nc;
        }
    strcpy(c[nc].label, label);
    memcpy(c[nc].pk, pk, n);
    c[nc].n = n;
    return nc + 1;
}

int main(int argc, char** argv)
{
    static char line[131072];
    static unsigned char der[20000], pub[3000], tmp[3000], sig[8000];
    static struct e5_cand cand[5];
    FILE* f;
    if (argc < 2 || !(f = fopen(argv[1], "r"))) { fprintf(stderr, "usage: adapter <vectors.txt>\n"); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), f)) {
        char* fl[11];
        void* key = NULL;
        size_t n, np = sizeof(pub), i;
        int r, nc = 0, own, kem, c;
        if (e5_split(line, fl, 11) < 10) continue;
        kem = strncmp(fl[0], "ML-KEM", 6) == 0;
        n = e5_unhex(fl[3], der);
        r = e5_import(fl[0], der, n, &key);
        printf("%s|%s|", fl[0], fl[1]);
        if (r == E5_UNSUPPORTED) { printf("N||\n"); continue; }
        if (r != E5_LOADED) { printf("R||\n"); continue; }
        own = e5_public(fl[0], key, pub, &np);
        printf(own ? "P|" : "L|");
        if (own) for (i = 0; i < np; i++) printf("%02x", pub[i]);
        printf("|");
        if (own) nc = e5_add_cand(cand, nc, "own", pub, np);
        nc = e5_add_cand(cand, nc, "seed", tmp, e5_unhex(fl[4], tmp));
        nc = e5_add_cand(cand, nc, "exp", tmp, e5_unhex(fl[5], tmp));
        if (!fl[4][0] && !fl[5][0]) nc = e5_add_cand(cand, nc, "base", tmp, e5_unhex(fl[6], tmp));
        nc = e5_add_cand(cand, nc, "control", tmp, e5_unhex(fl[7], tmp));
        if (kem) {
            static const char* name[] = {"ok", "mismatch", "refused", "encfail"};
            for (c = 0; c < nc; c++) {
                int u = e5_kem_roundtrip(fl[0], key, cand[c].pk, cand[c].n);
                printf("%s%s:%s", c ? "," : "", cand[c].label, name[u]);
            }
        } else {
            size_t ns = sizeof(sig);
            if (!e5_sign(fl[0], key, E5_MESSAGE, sizeof(E5_MESSAGE) - 1, sig, &ns)) {
                printf("sign:refused");
            } else {
                printf("sign:ok");
                for (c = 0; c < nc; c++) {
                    int v = e5_verify(fl[0], cand[c].pk, cand[c].n, E5_MESSAGE, sizeof(E5_MESSAGE) - 1, sig, ns);
                    printf(",%s:%s", cand[c].label, v == 1 ? "ok" : v == 0 ? "bad" : "pkfail");
                }
            }
        }
        printf("\n");
        e5_free(key);
    }
    fclose(f);
    return 0;
}
