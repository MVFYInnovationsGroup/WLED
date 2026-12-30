// SPDX-License-Identifier: EUPL-1.2
#pragma once
// How many short power-ons in a row this box has seen, for an owned box's
// recovery: whoever can switch the power off and on three times, quickly, is
// at the box. Portable, so the host tests run this exact code.
//
// A power-on is short when the power goes before shortMillis of uptime. A
// boot cannot know that about itself, so each boot is marked pending, and the
// next boot that finds the mark still there counts it. A boot that lasts
// clears the mark, and the count with it unless the count is already enough
// to recover, which stays for whoever reads it late until clear(). Any start
// that is not a power-on (a crash, an update, a restart command) clears the
// count. The count never includes the boot it runs in.
#include <stddef.h>
#include <stdint.h>

namespace mco_power {

// What a box's store answers when asked for a record.
enum class Load : uint8_t { Found, Empty, Failed };

// Short power-ons in a row that open an owned box's recovery, and the uptime
// a power-on must not reach to be short.
constexpr uint8_t powerOnsToRecover = 3;
constexpr uint32_t shortPowerOnMillis = 30000;

// Written whole on every change. 12 bytes:
//   0  u32 magic "MCP1"   4  u8 count   5  u8 pending (0 or 1)
//   6  u8[2] zero         8  u32 FNV-1a of bytes 0 to 7
struct PowerRecord {
  uint32_t magic;
  uint8_t count;    // short power-ons proven, in a row
  uint8_t pending;  // the last boot's short window had not passed
  uint8_t spare[2];
  uint32_t sum;
};
static_assert(sizeof(PowerRecord) == 12, "stored in flash as is");
static_assert(offsetof(PowerRecord, sum) == 8, "the sum covers the bytes before it");

// `Store` supplies Load load(PowerRecord&) and bool save(const PowerRecord&).
template <class Store>
class PowerCount {
  static constexpr uint32_t magic = 0x3150434d;  // MCP1
  Store& store_;
  uint8_t count_ = 0;

  static bool valid(const PowerRecord& r) {
    return r.magic == magic && r.sum == checksum(r) && r.pending <= 1 && !r.spare[0] && !r.spare[1];
  }
  // Damaged or unreadable storage is no count and no mark, never a count
  // that opens anything.
  PowerRecord read() {
    PowerRecord r{};
    if (store_.load(r) != Load::Found || !valid(r)) r = PowerRecord{};
    return r;
  }
  bool write(uint8_t count, bool pending) {
    PowerRecord r{};
    r.magic = magic;
    r.count = count;
    r.pending = pending;
    r.sum = checksum(r);
    return store_.save(r);
  }

public:
  static constexpr uint32_t shortMillis = shortPowerOnMillis;
  explicit PowerCount(Store& store) : store_(store) {}

  static uint32_t checksum(const PowerRecord& r) {
    uint32_t h = 2166136261u;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&r);
    for (size_t i = 0; i < offsetof(PowerRecord, sum); ++i) h = (h ^ p[i]) * 16777619u;
    return h;
  }

  // Early in every boot, exactly once: a second call in the same boot finds
  // this boot's own mark and counts it as a short power-on.
  void boot(bool powerOn) {
    const PowerRecord last = read();
    const uint8_t count = powerOn && last.pending ? uint8_t(last.count < 255 ? last.count + 1 : 255) : 0;
    // A mark that could not be written proves nothing next time, and a count
    // this boot could not record opens nothing now.
    count_ = write(count, true) ? count : 0;
  }
  // Once shortMillis have passed: this power-on was not short.
  void lasted() {
    if (count_ >= powerOnsToRecover && write(count_, false)) return;
    clear();
  }
  // After a recovery window opened: three short power-ons open it once.
  void clear() {
    count_ = 0;
    write(0, false);
  }
  // Proven short power-ons before this boot.
  uint8_t count() const { return count_; }
};

}  // namespace mco_power
