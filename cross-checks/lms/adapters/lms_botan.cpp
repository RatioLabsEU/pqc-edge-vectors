// E9 adapter for Botan (HSS_LMS_PublicKey from the raw HSS public key, PK_Verifier).
// An exception while decoding the key is reported as "keyreject"; during verification, as "invalid:exc".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#include <botan/hss_lms.h>
#include <botan/pubkey.h>
#include <cstdio>
#include <exception>
#include <span>
#include <vector>
extern "C" {
#include "lines.h"
}

int main(int argc, char** argv) {
   FILE* f = fopen(argv[1], "r");
   vec_t v;
   if(f == nullptr) {
      return 2;
   }
   while(read_vec(f, &v)) {
      std::vector<uint8_t> pk(v.pk, v.pk + v.pklen), msg(v.msg, v.msg + v.msglen), sig(v.sig, v.sig + v.siglen);
      try {
         Botan::HSS_LMS_PublicKey key{std::span<const uint8_t>(pk)};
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
      fflush(stdout);
      free_vec(&v);
   }
   return 0;
}
