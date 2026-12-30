// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The phones this box obeys (ADR 0026). The box decides: neither the relay
// nor the app can add a phone. Portable, so the host tests run this code.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "Noise.h"
#include "PowerCount.h"

namespace mco_power {

constexpr unsigned maxPhones = 12;
// Invitations stop one short, so a recovery's new owner always has a place.
constexpr unsigned maxAdded = maxPhones - 1;

struct Phone {
  uint8_t key[32];
  uint32_t added;   // Unix seconds, 0 when the box had no time
  uint8_t owner;    // 0 member, 1 owner, 2 the new owner of a recovery, in its handover
  uint8_t nameSize;
  char name[48];    // UTF-8, chosen by the owner
};
static_assert(sizeof(Phone) == 88, "stored in flash as is");

// Written whole after every change. An unreadable list counts as damaged, not
// as empty: an empty box is one anybody at home may claim. 1104 bytes, in the
// board's byte order:
//      0  u32 magic: "MCO2", or "MCO1" from images before handovers
//      4  u32 count of phones, 0 to 12
//      8  Phone[12], 88 bytes each: key 32, added u32, owner u8, nameSize u8,
//         name 48, then 2 bytes of padding
//   1064  u8[32] armed: the phone allowed to claim after power cycles
//   1096  u32 isArmed: 0 no, 1 armed, 2 busy (another phone asked too, so
//         this arm opens nothing)
//   1100  u32 FNV-1a of bytes 0 to 1099
// MCO1 allows owner 0 or 1 and isArmed 0 or 1. MCO2 also allows one phone
// with owner 2, while nothing is armed. Either loads; every commit writes MCO2.
// An image that knows only MCO1 reads an MCO2 list as damaged and stays locked.
struct RosterRecord {
  uint32_t magic;
  uint32_t count;
  Phone phones[maxPhones];
  uint8_t armed[32];
  uint32_t isArmed;
  uint32_t sum;
};
static_assert(sizeof(RosterRecord) == 1104 && offsetof(RosterRecord, armed) == 1064 &&
              offsetof(RosterRecord, isArmed) == 1096 && offsetof(RosterRecord, sum) == 1100, "stored in flash as is");

// Busy: another phone is setting up this box (409). Later: too soon, or too
// many writes since the box started (429). UpdateNeeded: the image runs below
// the box's security floor (426, SecurityFloor.h).
enum class Change : uint8_t { Done, Denied, Full, LastOwner, Unknown, Invalid, NotSaved, Busy, Later, UpdateNeeded };

// `Store` supplies: Load load(RosterRecord&) and bool save(const RosterRecord&).

template <class Store>
class Roster {
  static constexpr uint32_t magic = 0x324f434d, oldMagic = 0x314f434d;  // MCO2, MCO1
  static constexpr uint32_t claimMillis = 120000, armedMillis = 300000, armGapMillis = 30000;
  static constexpr uint32_t armed = 1, busy = 2;  // isArmed
  static constexpr unsigned askers = 4;
  Store& store_;
  RosterRecord data_{};
  bool healthy_ = false;
  uint32_t revision_ = 1;
  bool window_ = false;     // this start may accept data_.armed
  uint8_t claimant_[32] = {};
  uint32_t armedAt_ = 0;
  bool armKept_ = false;    // the open arm was made before this start
  uint32_t handoverAt_ = 0;
  uint8_t armWrites_ = 0;   // arm writes made or promised since this start
  bool endCounted_ = false; // the open arm's last write is among them
  // The last phones that asked to arm, for one arm per phone per 30 s.
  struct Ask {
    uint8_t key[32];
    uint32_t at;
    bool used;
  } asked_[askers] = {};

  static uint32_t checksum(const RosterRecord& r) {
    uint32_t h = 2166136261u;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&r);
    for (size_t i = 0; i < offsetof(RosterRecord, sum); ++i) h = (h ^ p[i]) * 16777619u;
    return h;
  }
  static bool valid(const RosterRecord& r) {
    if ((r.magic != magic && r.magic != oldMagic) || r.sum != checksum(r) || r.count > maxPhones) return false;
    const bool handovers = r.magic == magic;
    if (r.isArmed > (handovers ? busy : armed)) return false;
    unsigned newOwners = 0;
    for (unsigned i = 0; i < r.count; ++i) {
      const Phone& p = r.phones[i];
      if (p.owner > (handovers ? 2 : 1) || !nameValid(p.name, p.nameSize)) return false;
      newOwners += p.owner == 2;
      for (unsigned j = 0; j < i; ++j) if (sameBytes(p.key, r.phones[j].key, 32)) return false;
    }
    if (newOwners > 1 || (newOwners && r.isArmed)) return false;
    return r.count == 0 || hasOwner(r);
  }
  static bool hasOwner(const RosterRecord& r) {
    for (unsigned i = 0; i < r.count; ++i) if (r.phones[i].owner) return true;
    return false;
  }
  // The new owner of a recovery, or -1.
  static int handoverAt(const RosterRecord& r) {
    for (unsigned i = 0; i < r.count; ++i) if (r.phones[i].owner == 2) return int(i);
    return -1;
  }
  static void disarm(RosterRecord& r) {
    r.isArmed = 0;
    wipe(r.armed, 32);
  }
  static void drop(RosterRecord& r, unsigned at) {
    for (unsigned i = at; i + 1 < r.count; ++i) r.phones[i] = r.phones[i + 1];
    r.phones[--r.count] = Phone{};
  }
  // The last write of the open arm, which an arm made at this start has
  // already counted.
  void countEnd() {
    if (!endCounted_) ++armWrites_;
    endCounted_ = true;
  }
  bool commit(RosterRecord& next) {
    next.magic = magic;
    next.sum = checksum(next);
    if (!valid(next) || !store_.save(next)) return false;
    data_ = next;
    ++revision_;
    return true;
  }
  // False when this phone asked less than 30 s ago. Remembers the asks of the
  // last few phones; a phone it forgot may ask again, which costs no write
  // while an arm is open and counts against armBudget when none is.
  bool mayAsk(const uint8_t* key, uint32_t uptime) {
    Ask* slot = nullptr;
    for (Ask& a : asked_) {
      if (a.used && sameBytes(a.key, key, 32)) {
        if (uint32_t(uptime - a.at) < armGapMillis) return false;
        slot = &a;
        break;
      }
      if (!slot || !a.used || (slot->used && uint32_t(uptime - a.at) > uint32_t(uptime - slot->at))) slot = &a;
    }
    memcpy(slot->key, key, 32);
    slot->at = uptime;
    slot->used = true;
    return true;
  }
  static bool put(RosterRecord& r, const uint8_t* key, const char* name, size_t size, uint8_t owner, uint32_t now) {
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
  static constexpr uint32_t handoverMillis = 1800000;
  static constexpr uint8_t armBudget = 12, recoveryPowerOns = powerOnsToRecover;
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

  // `powerOn` is true only when the power was really removed, never for a
  // crash, an update or a restart command. `shortPowerOns` is PowerCount's
  // count of short power-ons before this one.
  bool begin(bool powerOn, uint8_t shortPowerOns) {
    healthy_ = window_ = false;
    armedAt_ = handoverAt_ = 0; // a handover under way starts its time again
    armKept_ = false;
    armWrites_ = 0;
    endCounted_ = false; // an arm kept from an earlier start
    for (Ask& a : asked_) a = Ask{};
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
      // A box nobody owns opens on one real power-on. An owned one only after
      // three proven short ones: a storm or one switch is not enough.
      const bool owned = data_.count != 0;
      if (data_.isArmed == armed && powerOn && (!owned || shortPowerOns >= recoveryPowerOns)) {
        window_ = true;
        memcpy(claimant_, data_.armed, 32);
      }
      // An owned box's arm waits through the power-ons that count towards
      // it. Otherwise one start only, whatever happens next.
      if (window_ || !owned || !powerOn || data_.isArmed != armed) {
        RosterRecord next = data_;
        disarm(next);
        if (!commit(next)) window_ = false;
      } else armKept_ = true;
    }
    return true;
  }
  // Call from the loop. A request left lying around must not wait for the
  // next power failure. True when a handover has just ended, and the new
  // owner is the only phone left.
  bool tick(uint32_t uptime) {
    if (!healthy_) return false;
    if (window_ && uptime >= claimMillis) window_ = false;
    // An arm kept from an earlier start lasts only while this power-on can
    // still be short: a power-on that lasts ends the run it was waiting for.
    if (data_.isArmed && uint32_t(uptime - armedAt_) >= (armKept_ ? shortPowerOnMillis : armedMillis)) {
      if (data_.isArmed == busy) {
        // It opens nothing. The next commit or start drops it from flash.
        disarm(data_);
      } else {
        RosterRecord next = data_;
        disarm(next);
        countEnd();
        if (!commit(next)) disarm(data_);
      }
    }
    const int at = handoverAt(data_);
    if (at < 0 || uint32_t(uptime - handoverAt_) < handoverMillis) return false;
    RosterRecord next{};
    next.count = 1;
    next.phones[0] = data_.phones[at];
    next.phones[0].owner = 1;
    if (commit(next)) return true;
    handoverAt_ = uptime; // storage refused: everyone stays, and it tries again later
    return false;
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
  // A recovery's new owner is on the list and the old phones still are.
  bool handingOver() const { return healthy_ && handoverAt(data_) >= 0; }
  // This start opened an owned box's recovery claim.
  bool recovering() const { return healthy_ && window_ && data_.count; }

  // Home network only. The phone asks, the person switches the power off and
  // on (three short times for a box with an owner), and the same phone claims.
  // A second phone's arm while one is open is refused, and makes the open one
  // useless too: nobody gets a box by someone else's power cycle.
  Change arm(const uint8_t* key, uint32_t uptime) {
    if (!healthy_) return Change::Denied;
    if (!mayAsk(key, uptime)) return Change::Later;
    // A claim window that is open, or a handover, belongs to one phone.
    if (window_ || handoverAt(data_) >= 0) return Change::Busy;
    if (data_.isArmed == armed && sameBytes(data_.armed, key, 32)) return Change::Done; // as it was: no write
    if (data_.isArmed == armed) {
      // This write is the arm's end: a busy arm expires without writing.
      RosterRecord next = data_;
      next.isArmed = busy;
      countEnd();
      if (!commit(next)) data_.isArmed = busy; // this start at least
      return Change::Busy;
    }
    if (data_.isArmed) return Change::Busy;
    // Each arm writes twice, now and when it ends. That bounds the flash a
    // stranger can wear out.
    if (armWrites_ + 2 > armBudget) return Change::Later;
    RosterRecord next = data_;
    memcpy(next.armed, key, 32);
    next.isArmed = armed;
    armKept_ = false;
    armWrites_ += 2;
    endCounted_ = true;
    if (!commit(next)) return Change::NotSaved;
    armedAt_ = uptime;
    return Change::Done;
  }
  bool mayClaim(const uint8_t* key) const { return healthy_ && window_ && sameBytes(claimant_, key, 32); }
  // A box nobody owns: the claimant is its owner. An owned box (recovery):
  // the new owner joins beside everyone for handoverMillis, while any owner
  // still at hand can remove it; then it replaces everyone (tick).
  Change claim(const uint8_t* key, const char* name, size_t size, uint32_t now, uint32_t uptime) {
    if (!mayClaim(key)) return Change::Denied;
    if (!nameValid(name, size)) return Change::Invalid;
    RosterRecord next{};
    if (data_.count) {
      next = data_;
      disarm(next); // nothing can be armed in a handover
      for (unsigned i = 0; i < next.count; ++i) if (sameBytes(next.phones[i].key, key, 32)) { drop(next, i); break; }
      if (!put(next, key, name, size, 2, now)) return Change::Full;
    } else put(next, key, name, size, 1, now);
    if (!commit(next)) return Change::NotSaved;
    window_ = false;
    handoverAt_ = uptime;
    return Change::Done;
  }

  Change add(const uint8_t* key, const char* name, size_t size, bool owner, uint32_t now) {
    if (!healthy_ || !data_.count) return Change::Denied;
    if (!nameValid(name, size)) return Change::Invalid;
    RosterRecord next = data_;
    for (unsigned i = 0; i < next.count; ++i) if (sameBytes(next.phones[i].key, key, 32)) {
      // Scanning an invitation again never takes access away. An owner's
      // invitation makes a recovery's new owner an owner like the others.
      if (owner) next.phones[i].owner = 1;
      return commit(next) ? Change::Done : Change::NotSaved;
    }
    if (next.count >= maxAdded || !put(next, key, name, size, owner, now)) return Change::Full;
    return commit(next) ? Change::Done : Change::NotSaved;
  }

  // An owner removes anyone. Anyone may leave. A recovery's new owner is not
  // an owner until its handover ends.
  Change remove(const uint8_t* by, const uint8_t* key) {
    const Phone* actor = find(by);
    if (!actor || (actor->owner != 1 && !sameBytes(by, key, 32))) return Change::Denied;
    RosterRecord next = data_;
    unsigned at = 0;
    while (at < next.count && !sameBytes(next.phones[at].key, key, 32)) ++at;
    if (at == next.count) return Change::Unknown;
    drop(next, at);
    if (!hasOwner(next)) return Change::LastOwner;
    return commit(next) ? Change::Done : Change::NotSaved;
  }

  // Before the box is sold.
  Change release(const uint8_t* by) {
    const Phone* actor = find(by);
    if (!actor || actor->owner != 1) return Change::Denied;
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
