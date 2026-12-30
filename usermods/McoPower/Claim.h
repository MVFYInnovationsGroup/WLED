// SPDX-License-Identifier: EUPL-1.2
#pragma once
// Registering a board that left the bench with the same firmware as every
// other one (ADR 0025). Portable, so the host tests run this exact code.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace mco_power {

// Reported to the phone on the home network while it waits.
enum class ClaimState : uint8_t {
  Idle = 0,     // never registered
  Working = 1,
  Done = 2,
  BadLabel = 3, // the label is for another box, or not ours
  Owned = 4,    // registered with an earlier credential: release it first
  Full = 5,     // no room for another board or phone
  Failed = 6,   // no answer, or an answer this build does not know
};

struct Claim {
  char label[87] = {}; // Ed25519 signature, checked by the relay
  char phone[65] = {}; // SHA-256 of the phone's key, never the key itself

  static bool base64(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
  }
  // Both go into a JSON body unescaped, so their alphabets are exact.
  bool set(const char* sig, const char* hash) {
    if (!sig || !hash || strlen(sig) != 86 || strlen(hash) != 64) return false;
    for (const char* p = sig; *p; ++p) if (!base64(*p)) return false;
    for (const char* p = hash; *p; ++p)
      if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
    memcpy(label, sig, sizeof(label));
    memcpy(phone, hash, sizeof(phone));
    return true;
  }
  // A locked box proves itself with its own key (ADR 0026). It sends its
  // phones separately, so the label admits nobody.
  static int locked(char* out, size_t size, const char* mac, const char* host, unsigned port, const char* token,
                    const char* label, const char* key) {
    constexpr unsigned body = 86 + 43 + sizeof("{\"label\":\"\",\"key\":\"\"}") - 1;
    const int n = snprintf(out, size,
        "POST /v1/device/%s/claim HTTP/1.1\r\nHost: %s:%u\r\nAuthorization: Bearer %s\r\n"
        "Connection: close\r\nContent-Type: application/json\r\nContent-Length: %u\r\n\r\n"
        "{\"label\":\"%s\",\"key\":\"%s\"}", mac, host, port, token, body, label, key);
    return n > 0 && size_t(n) < size ? n : 0;
  }
  static bool labelValid(const char* text) {
    if (strlen(text) != 86) return false;
    for (const char* p = text; *p; ++p) if (!base64(*p)) return false;
    return true;
  }
  int request(char* out, size_t size, const char* mac, const char* host, unsigned port, const char* token) const {
    constexpr unsigned body = 86 + 64 + sizeof("{\"label\":\"\",\"phone\":\"\"}") - 1;
    const int n = snprintf(out, size,
        "POST /v1/device/%s/claim HTTP/1.1\r\nHost: %s:%u\r\nAuthorization: Bearer %s\r\n"
        "Connection: close\r\nContent-Type: application/json\r\nContent-Length: %u\r\n\r\n"
        "{\"label\":\"%s\",\"phone\":\"%s\"}", mac, host, port, token, body, label, phone);
    return n > 0 && size_t(n) < size ? n : 0;
  }
};

inline ClaimState claimResult(unsigned status) {
  switch (status) {
    case 200: return ClaimState::Done;
    case 401: return ClaimState::BadLabel;
    case 409: case 410: return ClaimState::Owned;
    case 507: return ClaimState::Full;
    default: return ClaimState::Failed;
  }
}

// 32 random bytes as the 43 characters the relay expects.
inline void tokenText(const uint8_t (&bytes)[32], char (&out)[44]) {
  static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  unsigned at = 0;
  for (unsigned i = 0; i < 32; i += 3) {
    const uint32_t v = uint32_t(bytes[i]) << 16 | (i + 1 < 32 ? uint32_t(bytes[i + 1]) << 8 : 0) |
        (i + 2 < 32 ? bytes[i + 2] : 0);
    out[at++] = digits[v >> 18];
    out[at++] = digits[(v >> 12) & 63];
    out[at++] = digits[(v >> 6) & 63];
    if (i + 2 < 32) out[at++] = digits[v & 63];
  }
  out[at] = 0;
}

inline bool tokenValid(const char* text) {
  if (strlen(text) != 43) return false;
  for (const char* p = text; *p; ++p) if (!Claim::base64(*p)) return false;
  return true;
}

}  // namespace mco_power
