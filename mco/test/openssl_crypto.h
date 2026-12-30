// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The same primitives as NoiseCrypto.h, from a second library.
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <vector>
#include "Noise.h"

struct OpenSslCrypto {
  static bool random(uint8_t* out, size_t size) { return RAND_bytes(out, int(size)) == 1; }
  static bool dh(uint8_t* out, const uint8_t* secret, const uint8_t* pub) {
    EVP_PKEY* a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret, 32);
    EVP_PKEY* b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, pub, 32);
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new(a, nullptr);
    size_t size = 32;
    const bool ok = EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, b) == 1 &&
        EVP_PKEY_derive(c, out, &size) == 1 && size == 32;
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(a); EVP_PKEY_free(b);
    return ok;
  }
  static bool base(uint8_t* pub, const uint8_t* secret) {
    EVP_PKEY* a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret, 32);
    size_t size = 32;
    const bool ok = EVP_PKEY_get_raw_public_key(a, pub, &size) == 1;
    EVP_PKEY_free(a);
    return ok;
  }
  static std::vector<uint8_t> join(const mco_power::Part* p, size_t n) {
    std::vector<uint8_t> all;
    for (size_t i = 0; i < n; ++i) if (p[i].size) all.insert(all.end(), p[i].data, p[i].data + p[i].size);
    return all;
  }
  static bool hash(uint8_t* out, const mco_power::Part* p, size_t n) {
    const auto all = join(p, n);
    return EVP_Digest(all.data(), all.size(), out, nullptr, EVP_sha256(), nullptr) == 1;
  }
  static bool hmac(uint8_t* out, const uint8_t* key, const mco_power::Part* p, size_t n) {
    const auto all = join(p, n);
    static const uint8_t none = 0;
    return HMAC(EVP_sha256(), key, 32, all.empty() ? &none : all.data(), all.size(), out, nullptr);
  }
  static bool crypt(bool seal, const uint8_t* key, const uint8_t* nonce, const uint8_t* ad, size_t adSize,
                    const uint8_t* in, size_t size, uint8_t* out, uint8_t* tag) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    int n = 0;
    uint8_t spare[16];
    bool ok = EVP_CipherInit_ex(c, EVP_aes_256_gcm(), nullptr, key, nonce, seal) == 1 &&
        (!adSize || EVP_CipherUpdate(c, nullptr, &n, ad, int(adSize)) == 1) &&
        (!size || EVP_CipherUpdate(c, out, &n, in, int(size)) == 1) &&
        (seal || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1) &&
        EVP_CipherFinal_ex(c, spare, &n) == 1 &&
        (!seal || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(c);
    return ok;
  }
  static bool verify(const uint8_t* pub, const uint8_t* hash, const uint8_t* sig) {
    char group[] = "prime256v1";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<uint8_t*>(pub), 65), OSSL_PARAM_construct_end()};
    EVP_PKEY* key = nullptr;
    EVP_PKEY_CTX* make = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    bool ok = EVP_PKEY_fromdata_init(make) == 1 && EVP_PKEY_fromdata(make, &key, EVP_PKEY_PUBLIC_KEY, params) == 1;
    EVP_PKEY_CTX_free(make);
    ECDSA_SIG* pair = ECDSA_SIG_new();
    ECDSA_SIG_set0(pair, BN_bin2bn(sig, 32, nullptr), BN_bin2bn(sig + 32, 32, nullptr));
    uint8_t* der = nullptr;
    const int size = i2d_ECDSA_SIG(pair, &der);
    if (ok) {
      EVP_PKEY_CTX* c = EVP_PKEY_CTX_new(key, nullptr);
      ok = size > 0 && EVP_PKEY_verify_init(c) == 1 && EVP_PKEY_verify(c, der, size_t(size), hash, 32) == 1;
      EVP_PKEY_CTX_free(c);
    }
    OPENSSL_free(der);
    ECDSA_SIG_free(pair);
    EVP_PKEY_free(key);
    return ok;
  }
  class Sha {
    EVP_MD_CTX* ctx_ = EVP_MD_CTX_new();
  public:
    Sha() = default;
    ~Sha() { EVP_MD_CTX_free(ctx_); }
    Sha(const Sha&) = delete;
    Sha& operator=(const Sha&) = delete;
    bool start() { return EVP_DigestInit_ex(ctx_, EVP_sha256(), nullptr) == 1; }
    bool add(const uint8_t* data, size_t size) { return EVP_DigestUpdate(ctx_, data, size) == 1; }
    bool end(uint8_t* out) { return EVP_DigestFinal_ex(ctx_, out, nullptr) == 1; }
  };
  static bool seal(const uint8_t* k, const uint8_t* n, const uint8_t* ad, size_t a, const uint8_t* in, size_t s,
                   uint8_t* out, uint8_t* tag) { return crypt(true, k, n, ad, a, in, s, out, tag); }
  static bool open(const uint8_t* k, const uint8_t* n, const uint8_t* ad, size_t a, const uint8_t* in, size_t s,
                   uint8_t* out, const uint8_t* tag) {
    return crypt(false, k, n, ad, a, in, s, out, const_cast<uint8_t*>(tag));
  }
};
