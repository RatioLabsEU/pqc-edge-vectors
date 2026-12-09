/* E14 adapter for the X-Wing of BoringSSL (openssl/xwing.h). The interface takes arrays of fixed size, so a key or a
 * ciphertext of another length cannot be passed: reported as ERR:size. A function that returns 0 is ERR:fail.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/bytestring.h>
#include <openssl/xwing.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char *unhex(const char *s, size_t *len) {
  size_t n = strcmp(s, "-") == 0 ? 0 : strlen(s) / 2;
  unsigned char *b = malloc(n + 1);
  for (size_t i = 0; i < n; i++) { unsigned v; sscanf(s + 2 * i, "%2x", &v); b[i] = (unsigned char)v; }
  *len = n;
  return b;
}
static void hex(const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "r");
  char *line = NULL; size_t cap = 0;
  if (!f) return 2;
  while (getline(&line, &cap, f) > 0) {
    char *t[8]; int n = 0;
    for (char *p = strtok(line, " \n"); p && n < 8; p = strtok(NULL, " \n")) t[n++] = p;
    if (n < 6) continue;
    printf("%s %s ", t[0], t[1]);
    if (t[0][0] == 'D') {
      size_t skl, cl; unsigned char *sk = unhex(t[3], &skl), *c = unhex(t[4], &cl);
      struct XWING_private_key priv; CBS cbs; uint8_t ss[XWING_SHARED_SECRET_BYTES];
      CBS_init(&cbs, sk, skl);
      if (cl != XWING_CIPHERTEXT_BYTES) printf("ERR:size\n");
      else if (!XWING_parse_private_key(&priv, &cbs) || CBS_len(&cbs) != 0) printf("ERR:key\n");
      else if (!XWING_decap(ss, c, &priv)) printf("ERR:fail\n");
      else { hex(ss, sizeof ss); printf("\n"); }
      free(sk); free(c);
    } else {
      size_t ekl, esl; unsigned char *ek = unhex(t[3], &ekl), *es = unhex(t[4], &esl);
      uint8_t ct[XWING_CIPHERTEXT_BYTES], ss[XWING_SHARED_SECRET_BYTES];
      if (ekl != XWING_PUBLIC_KEY_BYTES || esl != 64) printf("ERR:size\n");
      else if (!XWING_encap_external_entropy(ct, ss, ek, es)) printf("ERR:fail\n");
      else { hex(ct, sizeof ct); printf(":"); hex(ss, sizeof ss); printf("\n"); }
      free(ek); free(es);
    }
    fflush(stdout);
  }
  return 0;
}
