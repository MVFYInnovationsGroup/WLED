// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The box's side of the encrypted channel (ADR 0026): Noise revision 34,
// Noise_IK_25519_AESGCM_SHA256 and, for invitations, IKpsk2. The host tests
// run this exact code against published vectors. No allocation.
//
// `Crypto` supplies the primitives, so the device and the tests can use
// different libraries:
//   static bool dh(uint8_t out[32], const uint8_t secret[32], const uint8_t pub[32]);
//   static bool base(uint8_t pub[32], const uint8_t secret[32]);
//   static bool random(uint8_t* out, size_t size);
//   static bool hash(uint8_t out[32], const Part* parts, size_t count);
//   static bool hmac(uint8_t out[32], const uint8_t key[32], const Part* parts, size_t count);
//   static bool seal(key, nonce[12], ad, adSize, in, size, out, tag[16]);
//   static bool open(key, nonce[12], ad, adSize, in, size, out, tag[16]);
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mco_power {

struct Part {
  const uint8_t* data;
  size_t size;
};

// The compiler may drop a plain memset on memory nobody reads again.
inline void wipe(void* data, size_t size) {
  volatile uint8_t* p = static_cast<volatile uint8_t*>(data);
  while (size--) *p++ = 0;
}

inline bool sameBytes(const uint8_t* a, const uint8_t* b, size_t size) {
  uint8_t difference = 0;
  while (size--) difference |= *a++ ^ *b++;
  return !difference;
}

constexpr size_t noiseKey = 32, noiseTag = 16;

// One direction of an established session.
template <class Crypto>
class Cipher {
  uint8_t key_[noiseKey] = {};
  uint64_t next_ = 0;
  bool set_ = false;
  static void nonce(uint8_t (&out)[12], uint64_t n) {
    memset(out, 0, 4);
    for (int i = 0; i < 8; ++i) out[4 + i] = uint8_t(n >> (56 - 8 * i));
  }
public:
  // Far below the point where AES-GCM needs a new key.
  static constexpr uint64_t limit = uint64_t(1) << 32;
  ~Cipher() { clear(); }
  void clear() { wipe(key_, sizeof(key_)); next_ = 0; set_ = false; }
  void set(const uint8_t* key) { memcpy(key_, key, noiseKey); next_ = 0; set_ = true; }
  bool ready() const { return set_ && next_ < limit; }
  uint64_t next() const { return next_; }
  // `out` holds the text and then its tag.
  bool seal(const uint8_t* ad, size_t adSize, const uint8_t* text, size_t size, uint8_t* out) {
    if (!ready()) return false;
    uint8_t n[12];
    nonce(n, next_);
    if (!Crypto::seal(key_, n, ad, adSize, text, size, out, out + size)) return false;
    ++next_;
    return true;
  }
  bool open(const uint8_t* ad, size_t adSize, const uint8_t* sealed, size_t size, uint8_t* out) {
    if (!ready() || size < noiseTag) return false;
    uint8_t n[12];
    nonce(n, next_);
    size -= noiseTag;
    if (!Crypto::open(key_, n, ad, adSize, sealed, size, out, sealed + size)) return false;
    ++next_;
    return true;
  }
  // A lost message leaves a gap. Going back is a replay and is refused. The
  // counter moves only after the message proves genuine.
  bool openAt(uint64_t at, const uint8_t* ad, size_t adSize, const uint8_t* sealed, size_t size, uint8_t* out) {
    if (!set_ || at < next_ || at >= limit) return false;
    const uint64_t before = next_;
    next_ = at;
    if (open(ad, adSize, sealed, size, out)) return true;
    next_ = before;
    return false;
  }
};

// The answering side of IK. The phone knows the box's public key from the
// label and always speaks first.
template <class Crypto>
class Responder {
  uint8_t chain_[32], hash_[32], ephemeral_[32], theirEphemeral_[32], theirStatic_[32];
  Cipher<Crypto> cipher_;
  bool heard_ = false, done_ = false, psk_ = false;

  bool mixHash(const uint8_t* data, size_t size) {
    const Part parts[] = {{hash_, 32}, {data, size}};
    uint8_t out[32];
    if (!Crypto::hash(out, parts, 2)) return false;
    memcpy(hash_, out, 32);
    return true;
  }
  static bool derive(const uint8_t* chain, const uint8_t* input, size_t size, uint8_t (*out)[32], unsigned count) {
    uint8_t temp[32];
    const Part in[] = {{input, size}};
    bool ok = Crypto::hmac(temp, chain, in, 1);
    for (unsigned i = 0; ok && i < count; ++i) {
      const uint8_t index = uint8_t(i + 1);
      const Part parts[] = {{i ? out[i - 1] : &index, i ? size_t(32) : size_t(1)}, {&index, 1}};
      ok = Crypto::hmac(out[i], temp, parts, i ? 2 : 1);
    }
    wipe(temp, sizeof(temp));
    return ok;
  }
  bool mixKey(const uint8_t* input, size_t size) {
    uint8_t out[2][32];
    const bool ok = derive(chain_, input, size, out, 2);
    if (ok) { memcpy(chain_, out[0], 32); cipher_.set(out[1]); }
    wipe(out, sizeof(out));
    return ok;
  }
  bool mixPsk(const uint8_t* psk) {
    uint8_t out[3][32];
    bool ok = derive(chain_, psk, 32, out, 3);
    if (ok) {
      memcpy(chain_, out[0], 32);
      ok = mixHash(out[1], 32);
      cipher_.set(out[2]);
    }
    wipe(out, sizeof(out));
    return ok;
  }
  bool mixDh(const uint8_t* secret, const uint8_t* pub) {
    uint8_t shared[32];
    const bool ok = Crypto::dh(shared, secret, pub) && mixKey(shared, 32);
    wipe(shared, sizeof(shared));
    return ok;
  }
  bool decrypt(const uint8_t* sealed, size_t size, uint8_t* out) {
    uint8_t before[32];
    memcpy(before, hash_, 32);
    // Hash the sealed bytes first: `out` may be the same memory.
    return mixHash(sealed, size) && cipher_.open(before, 32, sealed, size, out);
  }
  void start(bool psk) {
    static const char plain[] = "Noise_IK_25519_AESGCM_SHA256";
    static const char withPsk[] = "Noise_IKpsk2_25519_AESGCM_SHA256";
    static_assert(sizeof(plain) - 1 <= 32 && sizeof(withPsk) - 1 == 32, "names longer than a hash are hashed");
    memset(hash_, 0, 32);
    if (psk) memcpy(hash_, withPsk, 32);
    else memcpy(hash_, plain, sizeof(plain) - 1);
    memcpy(chain_, hash_, 32);
    psk_ = psk;
  }

public:
  static constexpr size_t helloOverhead = 32 + 48 + noiseTag, replyOverhead = 32 + noiseTag;
  Responder() { clear(); }
  ~Responder() { clear(); }
  void clear() {
    for (auto* bytes : {chain_, hash_, ephemeral_, theirEphemeral_, theirStatic_}) wipe(bytes, 32);
    cipher_.clear();
    heard_ = done_ = psk_ = false;
  }
  // Who is speaking. For an invitation they are not proven until their first
  // message inside the session: only then have they shown the secret.
  const uint8_t* phone() const { return theirStatic_; }
  const uint8_t* binding() const { return hash_; }

  // -> e, es, s, ss. `out` needs size - helloOverhead bytes.
  bool hear(const uint8_t* secret, const uint8_t* pub, bool psk, const uint8_t* prologue, size_t prologueSize,
            const uint8_t* message, size_t size, uint8_t* out) {
    clear();
    if (size < helloOverhead) return false;
    start(psk);
    memcpy(theirEphemeral_, message, 32);
    heard_ = mixHash(prologue, prologueSize) && mixHash(pub, 32) && mixHash(message, 32) &&
        (!psk || mixKey(message, 32)) && mixDh(secret, theirEphemeral_) &&
        decrypt(message + 32, 48, theirStatic_) && mixDh(secret, theirStatic_) &&
        decrypt(message + 80, size - 80, out);
    if (!heard_) clear();
    return heard_;
  }

  // <- e, ee, se (, psk). `out` needs size + replyOverhead bytes. `fixed` is
  // only for the published vectors.
  bool answer(const uint8_t* psk, const uint8_t* text, size_t size, uint8_t* out,
              Cipher<Crypto>& receive, Cipher<Crypto>& send, const uint8_t* fixed = nullptr) {
    if (!heard_ || done_ || bool(psk) != psk_) return false;
    done_ = true;
    if (fixed) memcpy(ephemeral_, fixed, 32);
    uint8_t before[32], keys[2][32];
    bool ok = (fixed || Crypto::random(ephemeral_, 32)) && Crypto::base(out, ephemeral_) && mixHash(out, 32) &&
        (!psk_ || mixKey(out, 32)) && mixDh(ephemeral_, theirEphemeral_) && mixDh(ephemeral_, theirStatic_) &&
        (!psk_ || mixPsk(psk));
    memcpy(before, hash_, 32);
    ok = ok && cipher_.seal(before, 32, text, size, out + 32) && mixHash(out + 32, size + noiseTag) &&
        derive(chain_, nullptr, 0, keys, 2);
    if (ok) { receive.set(keys[0]); send.set(keys[1]); }
    else { receive.clear(); send.clear(); }
    wipe(keys, sizeof(keys));
    wipe(ephemeral_, 32);
    wipe(chain_, 32);
    cipher_.clear();
    return ok;
  }
};

}  // namespace mco_power
