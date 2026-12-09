/* Common reader for the XMSS adapters (C and C++): one vector per line,
 * "<id> <expected> <X|M> <oid> <parameter set> <pk hex> <msg hex> <sig hex>", '-' for an empty field.
 * Every buffer is allocated with exactly its length, so that a memory checker sees any read past the end.
 * Each adapter prints "<id> <status>" with status valid | invalid[:detail] | keyreject[:detail] | na[:why].
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifndef XMSS_LINES_H
#define XMSS_LINES_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char id[96], expected[16], set[48];
    int mt;
    unsigned long oid;
    unsigned char *pk, *msg, *sig;
    size_t pklen, msglen, siglen;
} xvec_t;

static unsigned char *xunhex(const char *s, size_t *len)
{
    size_t n = strcmp(s, "-") == 0 ? 0 : strlen(s) / 2;
    unsigned char *b = (unsigned char *)malloc(n);
    for (size_t i = 0; i < n; i++) {
        unsigned int v;
        sscanf(s + 2 * i, "%2x", &v);
        b[i] = (unsigned char)v;
    }
    *len = n;
    return b;
}

/* Returns 1 if a vector was read. */
static int read_xvec(FILE *f, xvec_t *v)
{
    static char *line = NULL;
    static size_t cap = 0;
    char *tok[8], *save = NULL;
    if (getline(&line, &cap, f) <= 0)
        return 0;
    tok[0] = strtok_r(line, " \n", &save);
    for (int i = 1; i < 8; i++)
        tok[i] = strtok_r(NULL, " \n", &save);
    if (tok[7] == NULL)
        return 0;
    snprintf(v->id, sizeof v->id, "%s", tok[0]);
    snprintf(v->expected, sizeof v->expected, "%s", tok[1]);
    v->mt = tok[2][0] == 'M';
    v->oid = strtoul(tok[3], NULL, 10);
    snprintf(v->set, sizeof v->set, "%s", tok[4]);
    v->pk = xunhex(tok[5], &v->pklen);
    v->msg = xunhex(tok[6], &v->msglen);
    v->sig = xunhex(tok[7], &v->siglen);
    return 1;
}

static void free_xvec(xvec_t *v)
{
    free(v->pk);
    free(v->msg);
    free(v->sig);
}
#endif
