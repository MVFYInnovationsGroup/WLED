// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The phones this box obeys (ADR 0026). The box decides: neither the relay
// nor the app can add a phone. Portable, so the host tests run this code.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "Noise.h"

namespace mco_power {

constexpr unsigned maxPhones = 12;

struct Phone {
  uint8_t key[32];
  uint32_t added;   // Unix seconds, 0 when the box had no time
  uint8_t owner;    // 0 or 1
  uint8_t nameSize;
  char name[48];    // UTF-8, chosen by the owner
};
static_assert(sizeof(Phone) == 88, "stored in flash as is");

// Written whole after every change. An unreadable list counts as damaged, not
// as empty: an empty box is one anybody at home may claim.
struct RosterRecord {
  uint32_t magic;
  uint32_t count;
  Phone phones[maxPhones];
  uint8_t armed[32];  // the phone allowed to claim after a power cycle
  uint32_t isArmed;
  uint32_t sum;
};

enum class Change : uint8_t { Done, Denied, Full, LastOwner, Unknown, Invalid, NotSaved };

// `Store` supplies: Load load(RosterRecord&) and bool save(const RosterRecord&).
enum class Load : uint8_t { Found, Empty, Failed };

template <class Store>
class Roster {
  static constexpr uint32_t magic = 0x314f434d;  // MCO1
  static constexpr uint32_t claimMillis = 120000, armedMillis = 300000;
  Store& store_;
  RosterRecord data_{};
  bool healthy_ = false;
  uint32_t revision_ = 1;
  bool window_ = false;     // this start may accept data_.armed
  uint8_t claimant_[32] = {};
  uint32_t armedAt_ = 0;

  static uint32_t checksum(const RosterRecord& r) {
    uint32_t h = 2166136261u;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&r);
    for (size_t i = 0; i < offsetof(RosterRecord, sum); ++i) h = (h ^ p[i]) * 16777619u;
    return h;
  }
  static bool valid(const RosterRecord& r) {
    if (r.magic != magic || r.sum != checksum(r) || r.count > maxPhones || r.isArmed > 1) return false;
    for (unsigned i = 0; i < r.count; ++i) {
      const Phone& p = r.phones[i];
      if (p.owner > 1 || !nameValid(p.name, p.nameSize)) return false;
      for (unsigned j = 0; j < i; ++j) if (sameBytes(p.key, r.phones[j].key, 32)) return false;
    }
    return r.count == 0 || hasOwner(r);
  }
  static bool hasOwner(const RosterRecord& r) {
    for (unsigned i = 0; i < r.count; ++i) if (r.phones[i].owner) return true;
    return false;
  }
  bool commit(RosterRecord& next) {
    next.magic = magic;
    next.sum = checksum(next);
    if (!valid(next) || !store_.save(next)) return false;
    data_ = next;
    ++revision_;
    return true;
  }
  static bool put(RosterRecord& r, const uint8_t* key, const char* name, size_t size, bool owner, uint32_t now) {
    if (r.count >= maxPhones) return false;
    Phone& p = r.phones[r.count++];
    p = Phone{};
    memcpy(p.key, key, 32);
    memcpy(p.name, name, size);
    p.nameSize = uint8_t(size);
    p.owner = owner;
    p.added = now;
    return true;
  }

public:
  explicit Roster(Store& store) : store_(store) {}

  static bool nameValid(const char* name, size_t size) {
    if (!size || size > sizeof(Phone::name)) return false;
    // Names go into JSON replies: no quotes, backslashes or control bytes,
    // and only well-formed UTF-8.
    for (size_t i = 0; i < size;) {
      const uint8_t c = uint8_t(name[i]);
      if (c < 0x80) {
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') return false;
        ++i;
        continue;
      }
      const unsigned more = c >= 0xc2 && c <= 0xdf ? 1 : c >= 0xe0 && c <= 0xef ? 2 : c >= 0xf0 && c <= 0xf4 ? 3 : 0;
      if (!more || size - i <= more) return false;
      for (unsigned k = 1; k <= more; ++k) if ((uint8_t(name[i + k]) & 0xc0) != 0x80) return false;
      const uint8_t second = uint8_t(name[i + 1]);
      if ((c == 0xe0 && second < 0xa0) || (c == 0xed && second > 0x9f) ||
          (c == 0xf0 && second < 0x90) || (c == 0xf4 && second > 0x8f) || (c == 0xc2 && second < 0xa0)) return false;
      i += more + 1;
    }
    return true;
  }

  // `powerCycled` is true only when the power was really removed, never for
  // a crash, an update or a restart command.
  bool begin(bool powerCycled) {
    healthy_ = window_ = false;
    armedAt_ = 0;
    RosterRecord found{};
    switch (store_.load(found)) {
      case Load::Failed: return false;
      case Load::Empty: data_ = RosterRecord{}; break;
      case Load::Found:
        if (!valid(found)) return false;
        data_ = found;
    }
    healthy_ = true;
    if (data_.isArmed) {
      if (powerCycled) { window_ = true; memcpy(claimant_, data_.armed, 32); }
      // One start only, whatever happens next.
      RosterRecord next = data_;
      next.isArmed = 0;
      wipe(next.armed, 32);
      if (!commit(next)) window_ = false;
    }
    return true;
  }
  // Call from the loop. A request left lying around must not wait for the
  // next power failure.
  void tick(uint32_t uptime) {
    if (window_ && uptime >= claimMillis) window_ = false;
    if (data_.isArmed && uint32_t(uptime - armedAt_) >= armedMillis) {
      RosterRecord next = data_;
      next.isArmed = 0;
      wipe(next.armed, 32);
      if (!commit(next)) data_.isArmed = 0;
    }
  }

  bool healthy() const { return healthy_; }
  // Changes whenever the list does.
  uint32_t revision() const { return revision_; }
  unsigned count() const { return data_.count; }
  const Phone& at(unsigned i) const { return data_.phones[i]; }
  const Phone* find(const uint8_t* key) const {
    if (healthy_) for (unsigned i = 0; i < data_.count; ++i)
      if (sameBytes(data_.phones[i].key, key, 32)) return &data_.phones[i];
    return nullptr;
  }

  // Home network only. The phone asks, the person switches the power off and
  // on, and the same phone claims.
  Change arm(const uint8_t* key, uint32_t uptime) {
    if (!healthy_) return Change::Denied;
    RosterRecord next = data_;
    memcpy(next.armed, key, 32);
    next.isArmed = 1;
    if (!commit(next)) return Change::NotSaved;
    armedAt_ = uptime;
    return Change::Done;
  }
  bool mayClaim(const uint8_t* key) const { return healthy_ && window_ && sameBytes(claimant_, key, 32); }
  // The new owner replaces everyone. That is the recovery path.
  Change claim(const uint8_t* key, const char* name, size_t size, uint32_t now) {
    if (!mayClaim(key)) return Change::Denied;
    if (!nameValid(name, size)) return Change::Invalid;
    RosterRecord next{};
    put(next, key, name, size, true, now);
    if (!commit(next)) return Change::NotSaved;
    window_ = false;
    return Change::Done;
  }

  Change add(const uint8_t* key, const char* name, size_t size, bool owner, uint32_t now) {
    if (!healthy_ || !data_.count) return Change::Denied;
    if (!nameValid(name, size)) return Change::Invalid;
    RosterRecord next = data_;
    for (unsigned i = 0; i < next.count; ++i) if (sameBytes(next.phones[i].key, key, 32)) {
      // Scanning an invitation again never takes access away.
      next.phones[i].owner = next.phones[i].owner || owner;
      return commit(next) ? Change::Done : Change::NotSaved;
    }
    if (!put(next, key, name, size, owner, now)) return Change::Full;
    return commit(next) ? Change::Done : Change::NotSaved;
  }

  // An owner removes anyone. Anyone may leave.
  Change remove(const uint8_t* by, const uint8_t* key) {
    const Phone* actor = find(by);
    if (!actor || (!actor->owner && !sameBytes(by, key, 32))) return Change::Denied;
    RosterRecord next = data_;
    unsigned at = 0;
    while (at < next.count && !sameBytes(next.phones[at].key, key, 32)) ++at;
    if (at == next.count) return Change::Unknown;
    for (unsigned i = at; i + 1 < next.count; ++i) next.phones[i] = next.phones[i + 1];
    next.phones[--next.count] = Phone{};
    if (!hasOwner(next)) return Change::LastOwner;
    return commit(next) ? Change::Done : Change::NotSaved;
  }

  // Before the box is sold.
  Change release(const uint8_t* by) {
    const Phone* actor = find(by);
    if (!actor || !actor->owner) return Change::Denied;
    RosterRecord next{};
    return commit(next) ? Change::Done : Change::NotSaved;
  }
};

// One open invitation at a time, in memory only: a restart cancels it.
class Invitation {
  uint8_t secret_[32] = {};
  char name_[48] = {};
  uint8_t size_ = 0;
  uint32_t since_ = 0, serial_ = 0;
  bool owner_ = false, open_ = false;
public:
  static constexpr uint32_t life = 15 * 60 * 1000;
  ~Invitation() { close(); }
  void close() { wipe(secret_, 32); size_ = 0; open_ = owner_ = false; }
  bool offer(const uint8_t* secret, const char* name, size_t size, bool owner, uint32_t uptime) {
    if (!size || size > sizeof(name_)) return false;
    memcpy(secret_, secret, 32);
    memcpy(name_, name, size);
    size_ = uint8_t(size);
    owner_ = owner;
    since_ = uptime;
    ++serial_;
    return open_ = true;
  }
  // Null once used or expired.
  const uint8_t* secret(uint32_t uptime) {
    if (open_ && uint32_t(uptime - since_) >= life) close();
    return open_ ? secret_ : nullptr;
  }
  // Tells one invitation from the next. A phone that answered a canceled one
  // must not get in on its successor.
  uint32_t serial() const { return serial_; }
  const char* name() const { return name_; }
  size_t nameSize() const { return size_; }
  bool owner() const { return owner_; }
};

}  // namespace mco_power
