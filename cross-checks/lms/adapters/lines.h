/* Common reader for the LMS/HSS adapters (C and C++): one vector per line,
 * "<id> <expected> <pk hex> <msg hex> <sig hex>", '-' for an empty field.
 * Each adapter prints "<id> <status>" with status valid | invalid | keyreject[:detail] | na[:why].
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
#ifndef LINES_H
#define LINES_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char id[64];
    char expected[16];
    unsigned char *pk, *msg, *sig;
    size_t pklen, msglen, siglen;
} vec_t;

static unsigned char *unhex(const char *s, size_t *len)
{
    size_t n = strcmp(s, "-") == 0 ? 0 : strlen(s) / 2;
    unsigned char *b = (unsigned char *)malloc(n + 1);
    for (size_t i = 0; i < n; i++) {
        unsigned int v;
        sscanf(s + 2 * i, "%2x", &v);
        b[i] = (unsigned char)v;
    }
    *len = n;
    return b;
}

/* Returns 1 if a vector was read. */
static int read_vec(FILE *f, vec_t *v)
{
    static char *line = NULL;
    static size_t cap = 0;
    char *tok[5], *save = NULL;
    if (getline(&line, &cap, f) <= 0)
        return 0;
    tok[0] = strtok_r(line, " \n", &save);
    for (int i = 1; i < 5; i++)
        tok[i] = strtok_r(NULL, " \n", &save);
    if (tok[4] == NULL)
        return 0;
    snprintf(v->id, sizeof v->id, "%s", tok[0]);
    snprintf(v->expected, sizeof v->expected, "%s", tok[1]);
    v->pk = unhex(tok[2], &v->pklen);
    v->msg = unhex(tok[3], &v->msglen);
    v->sig = unhex(tok[4], &v->siglen);
    return 1;
}

static void free_vec(vec_t *v)
{
    free(v->pk);
    free(v->msg);
    free(v->sig);
}

static unsigned long be32(const unsigned char *p)
{
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | p[3];
}
#endif
