// E15 adapter for Botan (XMSS_PublicKey from the raw public key, PK_Verifier). Botan has XMSS only, not XMSS^MT.
// Botan takes the parameter set from the OID of the key, not from the caller. An exception while decoding the key is
// reported as "keyreject"; during verification, as "invalid:exc".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#include <botan/pubkey.h>
#include <botan/xmss.h>
#include <cstdio>
#include <exception>
#include <span>
#include <vector>
extern "C" {
#include "xmss_lines.h"
}

int main(int argc, char** argv) {
   FILE* f = argc > 1 ? fopen(argv[1], "r") : nullptr;
   xvec_t v;
   if(f == nullptr) {
      return 2;
   }
   while(read_xvec(f, &v)) {
      if(v.mt) {
         printf("%s na:xmssmt\n", v.id);
      } else {
         std::vector<uint8_t> pk(v.pk, v.pk + v.pklen), msg(v.msg, v.msg + v.msglen), sig(v.sig, v.sig + v.siglen);
         try {
            Botan::XMSS_PublicKey key{std::span<const uint8_t>(pk)};
            try {
               Botan::PK_Verifier ver(key, "");
               bool ok = ver.verify_message(msg, sig);
               printf("%s %s\n", v.id, ok ? "valid" : "invalid");
            } catch(std::exception& e) {
               printf("%s invalid:exc\n", v.id);
            }
         } catch(std::exception& e) {
            printf("%s keyreject\n", v.id);
         }
      }
      fflush(stdout);
      free_xvec(&v);
   }
   return 0;
}
