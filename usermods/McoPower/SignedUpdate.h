// SPDX-License-Identifier: EUPL-1.2
#pragma once
// Firmware only we can sign (ADR 0026, point 5). Portable, so the host tests
// run this exact code. The release file is this header, then the image:
//   0   "MCOBOX2\n"
//   8   board name, 32 bytes, zero padded
//   40  security version, u32
//   44  readable version, 32 bytes, zero padded
//   76  image size, u32
//   80  SHA-256 of the image
//   112 signing key: 0 main, 1 spare. Then three zero bytes.
//   116 SHA-256 of the server it uses, as "host:port"
//   148 ECDSA P-256 signature over the 148 bytes before it, r and s
// Numbers are big-endian. The release tooling makes these files and signs
// them offline.
#include "Noise.h"

namespace mco_power {

// The number in the magic. A box reports it as `mcoRelease`; the first locked
// test builds, which took MCOBOX1 only, report none.
constexpr int releaseFormat = 2;
constexpr size_t releaseSigned = 148, releaseHeader = releaseSigned + 64, maxFirmware = 3 * 1024 * 1024;

enum class Release : uint8_t { Good, Damaged, NotOurs, OtherBoard, Older, TooLarge, OtherServer };

struct UpdateRules {
  const char* board;
  uint32_t security;           // the lowest a release may carry: SecurityFloor::effective()
  const uint8_t (*keys)[65];   // main, then spare: uncompressed P-256 points
  size_t space;                // of the slot it would go into
  const uint8_t* server;       // SHA-256 of "host:port"
};

// `Crypto` adds, for this file:
//   static bool verify(const uint8_t pub[65], const uint8_t hash[32], const uint8_t sig[64]);
//   struct Sha { bool start(); bool add(const uint8_t*, size_t); bool end(uint8_t[32]); };
// `Flash` supplies begin(size), write(data, size), finish() and abort(). Only
// finish() may make the new image the one that starts next.
template <class Crypto, class Flash>
class SignedUpdate {
  Flash& flash_;
  UpdateRules rules_;
  typename Crypto::Sha sha_;
  uint8_t digest_[32] = {}, phone_[32] = {};
  size_t size_ = 0, written_ = 0;
  uint32_t since_ = 0;
  bool approved_ = false, writing_ = false;

  static uint32_t number(const uint8_t* p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
  }
  static bool textValid(const uint8_t* p, size_t size) {
    size_t n = 0;
    while (n < size && p[n]) if (p[n] <= ' ' || p[n] > '~') return false; else ++n;
    if (!n || n == size) return false;
    for (; n < size; ++n) if (p[n]) return false;
    return true;
  }
public:
  static constexpr uint32_t life = 120000;
  SignedUpdate(Flash& flash, const UpdateRules& rules) : flash_(flash), rules_(rules) {}
  ~SignedUpdate() { cancel(); }

  void cancel() {
    if (writing_) flash_.abort();
    approved_ = writing_ = false;
    size_ = written_ = 0;
  }
  // First step. Nothing is written, and a refused file is never uploaded.
  // `bound`: this box is registered with its server. Another one knows neither
  // the box nor its phones, so moving there takes more than an update.
  Release review(const uint8_t* header, size_t size, const uint8_t* phone, uint32_t uptime, bool bound) {
    cancel();
    if (size != releaseHeader || memcmp(header, "MCOBOX2\n", 8) || header[112] > 1 ||
        header[113] || header[114] || header[115]) return Release::Damaged;
    uint8_t hash[32];
    const Part all[] = {{header, releaseSigned}};
    if (!Crypto::hash(hash, all, 1) || !Crypto::verify(rules_.keys[header[112]], hash, header + releaseSigned)) return Release::NotOurs;
    // Only now is anything in the header worth reading.
    if (!textValid(header + 8, 32) || !textValid(header + 44, 32)) return Release::Damaged;
    if (strcmp(reinterpret_cast<const char*>(header) + 8, rules_.board)) return Release::OtherBoard;
    if (number(header + 40) < rules_.security) return Release::Older;
    if (bound && !sameBytes(header + 116, rules_.server, 32)) return Release::OtherServer;
    const uint32_t bytes = number(header + 76);
    if (bytes < 1024 || bytes > maxFirmware || bytes > rules_.space) return Release::TooLarge;
    memcpy(digest_, header + 80, 32);
    memcpy(phone_, phone, 32);
    size_ = bytes;
    since_ = uptime;
    approved_ = true;
    return Release::Good;
  }
  // Second step, by the same phone, soon, with exactly the promised size.
  bool begin(const uint8_t* phone, size_t size, uint32_t uptime) {
    const bool ok = approved_ && size == size_ && sameBytes(phone, phone_, 32) && uint32_t(uptime - since_) < life;
    approved_ = false;
    if (!ok || !sha_.start()) return false;
    writing_ = true;
    if (flash_.begin(size)) return true;
    cancel();
    return false;
  }
  bool write(const uint8_t* data, size_t size) {
    if (!writing_) return false;
    if (size > size_ - written_ || !sha_.add(data, size) || !flash_.write(data, size)) { cancel(); return false; }
    written_ += size;
    return true;
  }
  bool finish() {
    uint8_t actual[32];
    if (!writing_ || written_ != size_ || !sha_.end(actual) || !sameBytes(actual, digest_, 32)) { cancel(); return false; }
    writing_ = false;
    return flash_.finish();
  }
};

}  // namespace mco_power
