// SPDX-License-Identifier: EUPL-1.2
#pragma once
// Noise.h on mbedTLS, which the ESP32 libraries already contain. The host
// tests compile this file too when mbedTLS is installed.
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <mbedtls/version.h>
#include "Noise.h"
#ifdef ESP_PLATFORM
#include <esp_random.h>
#else
#include <stdio.h>
#endif

namespace mco_power {

struct MbedCrypto {
  // On the device call this only with the radio on: esp_random is a true
  // random source then.
  static bool random(uint8_t* out, size_t size) {
#ifdef ESP_PLATFORM
    esp_fill_random(out, size);
    return true;
#else
    FILE* source = fopen("/dev/urandom", "rb");
    const bool ok = source && fread(out, 1, size, source) == size;
    if (source) fclose(source);
    return ok;
#endif
  }
  static int blind(void*, unsigned char* out, size_t size) { return random(out, size) ? 0 : -1; }

  static bool multiply(uint8_t* out, const uint8_t* secret, const uint8_t* pub) {
    mbedtls_ecp_group group;
    mbedtls_ecp_point point, result;
    mbedtls_mpi scalar;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    mbedtls_ecp_point_init(&result);
    mbedtls_mpi_init(&scalar);
    uint8_t key[32];
    memcpy(key, secret, 32);
    key[0] &= 248;
    key[31] = uint8_t((key[31] & 127) | 64);
    size_t written = 0;
    bool ok = !mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_CURVE25519) &&
        !mbedtls_mpi_read_binary_le(&scalar, key, 32) &&
        !mbedtls_ecp_point_read_binary(&group, &point, pub, 32) &&
        !mbedtls_ecp_mul(&group, &result, &scalar, &point, blind, nullptr) &&
        !mbedtls_ecp_point_write_binary(&group, &result, MBEDTLS_ECP_PF_UNCOMPRESSED, &written, out, 32) &&
        written == 32;
    // An all-zero result means the other side sent a point of small order.
    uint8_t any = 0;
    for (int i = 0; ok && i < 32; ++i) any |= out[i];
    mbedtls_platform_zeroize(key, sizeof(key));
    mbedtls_mpi_free(&scalar);
    mbedtls_ecp_point_free(&result);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return ok && any;
  }
  static bool dh(uint8_t* out, const uint8_t* secret, const uint8_t* pub) { return multiply(out, secret, pub); }
  static bool base(uint8_t* pub, const uint8_t* secret) {
    static const uint8_t nine[32] = {9};
    return multiply(pub, secret, nine);
  }

  static bool hash(uint8_t* out, const Part* parts, size_t count) {
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    bool ok = !start(ctx);
    for (size_t i = 0; ok && i < count; ++i) if (parts[i].size) ok = !feed(ctx, parts[i]);
    ok = ok && !finish(ctx, out);
    mbedtls_sha256_free(&ctx);
    return ok;
  }
  static bool hmac(uint8_t* out, const uint8_t* key, const Part* parts, size_t count) {
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    bool ok = !mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1) &&
        !mbedtls_md_hmac_starts(&ctx, key, 32);
    for (size_t i = 0; ok && i < count; ++i)
      if (parts[i].size) ok = !mbedtls_md_hmac_update(&ctx, parts[i].data, parts[i].size);
    ok = ok && !mbedtls_md_hmac_finish(&ctx, out);
    mbedtls_md_free(&ctx);
    return ok;
  }
  static bool seal(const uint8_t* key, const uint8_t* nonce, const uint8_t* ad, size_t adSize,
                   const uint8_t* in, size_t size, uint8_t* out, uint8_t* tag) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    const bool ok = !mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) &&
        !mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, size, nonce, 12, ad, adSize, in, out, noiseTag, tag);
    mbedtls_gcm_free(&ctx);
    return ok;
  }
  static bool open(const uint8_t* key, const uint8_t* nonce, const uint8_t* ad, size_t adSize,
                   const uint8_t* in, size_t size, uint8_t* out, const uint8_t* tag) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    const bool ok = !mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) &&
        !mbedtls_gcm_auth_decrypt(&ctx, size, nonce, 12, ad, adSize, tag, noiseTag, in, out);
    mbedtls_gcm_free(&ctx);
    return ok;
  }

  // ECDSA P-256 over a SHA-256 hash. `pub` is an uncompressed point.
  static bool verify(const uint8_t* pub, const uint8_t* hash, const uint8_t* sig) {
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    const bool ok = !mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) &&
        !mbedtls_ecp_point_read_binary(&group, &point, pub, 65) && !mbedtls_ecp_check_pubkey(&group, &point) &&
        !mbedtls_mpi_read_binary(&r, sig, 32) && !mbedtls_mpi_read_binary(&s, sig + 32, 32) &&
        !mbedtls_ecdsa_verify(&group, hash, 32, &point, &r, &s);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return ok;
  }
  class Sha {
    mbedtls_sha256_context ctx_;
  public:
    Sha() { mbedtls_sha256_init(&ctx_); }
    ~Sha() { mbedtls_sha256_free(&ctx_); }
    Sha(const Sha&) = delete;
    Sha& operator=(const Sha&) = delete;
    bool start() { mbedtls_sha256_free(&ctx_); mbedtls_sha256_init(&ctx_); return !MbedCrypto::start(ctx_); }
    bool add(const uint8_t* data, size_t size) { return !feed(ctx_, Part{data, size}); }
    bool end(uint8_t* out) { return !MbedCrypto::finish(ctx_, out); }
  };

private:
#if MBEDTLS_VERSION_MAJOR >= 3
  static int start(mbedtls_sha256_context& c) { return mbedtls_sha256_starts(&c, 0); }
  static int feed(mbedtls_sha256_context& c, const Part& p) { return mbedtls_sha256_update(&c, p.data, p.size); }
  static int finish(mbedtls_sha256_context& c, uint8_t* out) { return mbedtls_sha256_finish(&c, out); }
#else
  static int start(mbedtls_sha256_context& c) { return mbedtls_sha256_starts_ret(&c, 0); }
  static int feed(mbedtls_sha256_context& c, const Part& p) { return mbedtls_sha256_update_ret(&c, p.data, p.size); }
  static int finish(mbedtls_sha256_context& c, uint8_t* out) { return mbedtls_sha256_finish_ret(&c, out); }
#endif
};

}  // namespace mco_power
