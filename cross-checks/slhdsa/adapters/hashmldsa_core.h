/* Family E7: common core that runs our HashML-DSA verification vectors through a library written in C. The ML-DSA
 * adapters of the published harnesses have no pre-hash interface; these are new.
 *
 * Each adapter defines:
 *   const char* lib_name(void);
 *   void lib_init(void);
 *   int  lib_verify(int p, const char* hash, pk, npk, ph, nph, ctx, nctx, sig, nsig);
 *        1 = accepted; 0 = rejected (the library verified and said no);
 *        REFUSES = the library returned an argument error (it did not get to verify);
 *        NO_INTERFACE = the adapter has no way to ask it for that hash function
 * The library receives PH(M) already computed (field ph), which is what its interfaces ask for.
 *
 * Usage:  <program> <file written by to_text.py> <44|65|87>
 * Format of each line:  tcId|result|hashAlg|public key|message|context|PH(M)|signature|comment
 * "valid" must be accepted and "invalid" not; "acceptable" (a hash weaker than the parameter set, or a SHAKE256 length
 * by convention) is only counted: accepted, rejected or refused.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#ifndef HASHMLDSA_CORE_H
#define HASHMLDSA_CORE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REFUSES (-2)
#define NO_INTERFACE (-1)

const char* lib_name(void);
void lib_init(void);
int lib_verify(int p, const char* hash, const uint8_t* pk, size_t npk, const uint8_t* ph, size_t nph,
               const uint8_t* ctx, size_t nctx, const uint8_t* sig, size_t nsig);

#define CORE_MAXB 20000
static size_t core_hex(const char* s, uint8_t* out)
{
    size_t n = 0;
    while (s[0] && s[1] && n < CORE_MAXB) {
        unsigned v;
        if (sscanf(s, "%2x", &v) != 1) break;
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}

int main(int argc, char** argv)
{
    static char line[200000];
    static uint8_t pk[CORE_MAXB], ph[CORE_MAXB], ctx[CORE_MAXB], sig[CORE_MAXB];
    FILE* f = argc > 2 ? fopen(argv[1], "r") : NULL;
    int p = argc > 2 ? atoi(argv[2]) : 0;
    long n = 0, pass = 0, inv_acc = 0, val_rej = 0, none = 0, acc[3] = {0, 0, 0};

    if (f == NULL) { printf("usage: program <vectors> <44|65|87>\n"); return 2; }
    lib_init();
    while (fgets(line, sizeof(line), f)) {
        char* x[9];
        char* q = line;
        int i, r;
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; i < 9; i++) {
            x[i] = q;
            if (i < 8) { q = strchr(q, '|'); if (q == NULL) break; *q++ = 0; }
        }
        if (i < 8) continue;
        r = lib_verify(p, x[2], pk, core_hex(x[3], pk), ph, core_hex(x[6], ph), ctx, core_hex(x[5], ctx), sig,
                       core_hex(x[7], sig));
        if (strlen(x[5]) / 2 > 255 && r != 1) r = 0; /* 256-byte context: any refusal is a rejection */
        if (r == NO_INTERFACE) { none++; continue; }
        if (strcmp(x[1], "acceptable") == 0) { acc[r == 1 ? 0 : r == 0 ? 1 : 2]++; continue; }
        n++;
        if (strcmp(x[1], "valid") == 0) {
            if (r == 1) pass++;
            else { val_rej++; printf("  valid %s  tcId=%s [%s] %s\n", r == 0 ? "rejected" : "refused", x[0], x[2], x[8]); }
        } else {
            if (r != 1) pass++;
            else { inv_acc++; printf("  INVALID ACCEPTED  tcId=%s [%s] %s\n", x[0], x[2], x[8]); }
        }
    }
    printf("%-22s HashML-DSA-%d verification: vectors=%ld pass=%ld INVALID ACCEPTED=%ld valid rejected=%ld"
           " | acceptable: accepts=%ld rejects=%ld refuses=%ld | no interface=%ld\n",
           lib_name(), p, n, pass, inv_acc, val_rej, acc[0], acc[1], acc[2], none);
    return 0;
}
#endif
