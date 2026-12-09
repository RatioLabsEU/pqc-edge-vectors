/* E14 adapter for the X-Wing of libsodium (crypto_kem_xwing.h, in the 1.0.22 release). Same output as the
 * adapters in cross-checks/xwing. The interface takes arrays of fixed size, so a key or a ciphertext of another
 * length cannot be passed: reported as ERR:size. A function that returns non-zero is ERR:fail.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sodium.h>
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
static void hex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }

int main(int argc, char **argv) {
  FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
  char *line = NULL; size_t cap = 0;
  if (!f || sodium_init() < 0) return 2;
  while (getline(&line, &cap, f) > 0) {
    char *t[8]; int n = 0;
    for (char *p = strtok(line, " \n"); p && n < 8; p = strtok(NULL, " \n")) t[n++] = p;
    if (n < 6) continue;
    printf("%s %s ", t[0], t[1]);
    if (t[0][0] == 'D') {
      size_t skl, cl; unsigned char *sk = unhex(t[3], &skl), *c = unhex(t[4], &cl);
      unsigned char ss[crypto_kem_xwing_SHAREDSECRETBYTES];
      if (cl != crypto_kem_xwing_CIPHERTEXTBYTES || skl != crypto_kem_xwing_SECRETKEYBYTES) printf("ERR:size\n");
      else if (crypto_kem_xwing_dec(ss, c, sk) != 0) printf("ERR:fail\n");
      else { hex(ss, sizeof ss); printf("\n"); }
      free(sk); free(c);
    } else {
      size_t ekl, esl; unsigned char *ek = unhex(t[3], &ekl), *es = unhex(t[4], &esl);
      unsigned char ct[crypto_kem_xwing_CIPHERTEXTBYTES], ss[crypto_kem_xwing_SHAREDSECRETBYTES];
      if (ekl != crypto_kem_xwing_PUBLICKEYBYTES || esl != 64) printf("ERR:size\n");
      else if (crypto_kem_xwing_enc_deterministic(ct, ss, ek, es) != 0) printf("ERR:fail\n");
      else { hex(ct, sizeof ct); printf(":"); hex(ss, sizeof ss); printf("\n"); }
      free(ek); free(es);
    }
    fflush(stdout);
  }
  return 0;
}
