/* Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0. */
// E5 · Botan 3. Import: PKCS8::load_key on a memory source, nothing left over. Public key:
// raw_public_key_bits. Use: PK_KEM_Encryptor ("Raw") on an ML_KEM_PublicKey made from the candidate bytes and
// PK_KEM_Decryptor on the loaded key; PK_Signer / PK_Verifier with default options for ML-DSA. Botan reports
// failures with exceptions; verify_message returns a bool.
#include <botan/data_src.h>
#include <botan/ml_dsa.h>
#include <botan/ml_kem.h>
#include <botan/pk_keys.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>
#include <botan/system_rng.h>
#include <cstring>
#include <memory>
#include "common.h"

static Botan::System_RNG& rng()
{
    static Botan::System_RNG r;
    return r;
}

static std::unique_ptr<Botan::Public_Key> public_from_raw(const char* ps, const unsigned char* pk, size_t npk)
{
    std::span<const uint8_t> b(pk, npk);
    if (!strcmp(ps, "ML-KEM-512")) return std::make_unique<Botan::ML_KEM_PublicKey>(b, Botan::KyberMode::ML_KEM_512);
    if (!strcmp(ps, "ML-KEM-768")) return std::make_unique<Botan::ML_KEM_PublicKey>(b, Botan::KyberMode::ML_KEM_768);
    if (!strcmp(ps, "ML-KEM-1024"))
        return std::make_unique<Botan::ML_KEM_PublicKey>(b, Botan::KyberMode::ML_KEM_1024);
    if (!strcmp(ps, "ML-DSA-44")) return std::make_unique<Botan::ML_DSA_PublicKey>(b, Botan::DilithiumMode::ML_DSA_4x4);
    if (!strcmp(ps, "ML-DSA-65")) return std::make_unique<Botan::ML_DSA_PublicKey>(b, Botan::DilithiumMode::ML_DSA_6x5);
    if (!strcmp(ps, "ML-DSA-87")) return std::make_unique<Botan::ML_DSA_PublicKey>(b, Botan::DilithiumMode::ML_DSA_8x7);
    return nullptr;
}

int e5_import(const char* ps, const unsigned char* der, size_t n, void** key)
{
    (void)ps;
    try {
        Botan::DataSource_Memory src(der, n);
        auto k = Botan::PKCS8::load_key(src);
        if (!k || !src.end_of_data()) return E5_REFUSED;
        *key = k.release();
        return E5_LOADED;
    } catch (const std::exception&) {
        return E5_REFUSED;
    }
}

int e5_public(const char* ps, void* key, unsigned char* pub, size_t* npub)
{
    (void)ps;
    try {
        auto b = static_cast<Botan::Private_Key*>(key)->raw_public_key_bits();
        if (b.size() > *npub) return 0;
        std::memcpy(pub, b.data(), b.size());
        *npub = b.size();
        return 1;
    } catch (const std::exception&) {
        return 0;
    }
}

int e5_kem_roundtrip(const char* ps, void* key, const unsigned char* pk, size_t npk)
{
    Botan::secure_vector<uint8_t> ss1;
    std::vector<uint8_t> ct;
    try {
        auto pub = public_from_raw(ps, pk, npk);
        if (!pub) return E5_USE_ENCFAIL;
        Botan::PK_KEM_Encryptor enc(*pub, "Raw");
        auto r = enc.encrypt(rng(), 32);
        ss1 = r.shared_key();
        ct = r.encapsulated_shared_key();
    } catch (const std::exception&) {
        return E5_USE_ENCFAIL;
    }
    try {
        Botan::PK_KEM_Decryptor dec(*static_cast<Botan::Private_Key*>(key), rng(), "Raw");
        auto ss2 = dec.decrypt(ct, 32);
        return ss1 == ss2 ? E5_USE_OK : E5_USE_MISMATCH;
    } catch (const std::exception&) {
        return E5_USE_REFUSED;
    }
}

int e5_sign(const char* ps, void* key, const unsigned char* msg, size_t nmsg, unsigned char* sig, size_t* nsig)
{
    (void)ps;
    try {
        Botan::PK_Signer s(*static_cast<Botan::Private_Key*>(key), rng());
        auto b = s.sign_message(msg, nmsg, rng());
        if (b.size() > *nsig) return 0;
        std::memcpy(sig, b.data(), b.size());
        *nsig = b.size();
        return 1;
    } catch (const std::exception&) {
        return 0;
    }
}

int e5_verify(const char* ps, const unsigned char* pk, size_t npk, const unsigned char* msg, size_t nmsg,
              const unsigned char* sig, size_t nsig)
{
    std::unique_ptr<Botan::Public_Key> pub;
    try {
        pub = public_from_raw(ps, pk, npk);
    } catch (const std::exception&) {
        return -1;
    }
    if (!pub) return -1;
    try {
        Botan::PK_Verifier v(*pub);
        return v.verify_message(msg, nmsg, sig, nsig) ? 1 : 0;
    } catch (const std::exception&) {
        return 0;
    }
}

void e5_free(void* key) { delete static_cast<Botan::Private_Key*>(key); }
