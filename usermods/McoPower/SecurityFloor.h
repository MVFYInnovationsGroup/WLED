// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The lowest security version this box accepts, kept across images.
// Portable, so the host tests run this exact code.
//
// An image's own security version is compiled in (MCO_SECURITY). WLED's
// boot-loop handling starts the previous image again when a new one keeps
// crashing (util.cpp:1065, :1134 at 54ad04bd), and that image carries a lower
// number. The floor is stored, so the number survives the swap.
//
// A new image raises the floor only once it has proven healthy: healthyMillis
// of uptime and one completed session. Until then a swap back is a legitimate
// rollback, to an image whose number is the floor. A swap after that boots an
// image below the floor, which runs in update-needed mode: the lights keep
// going, and the box takes little more than an update (SecureBox).
#include <stddef.h>
#include <stdint.h>
#include "PowerCount.h"

namespace mco_power {

// Uptime an image needs, with one completed session, to prove healthy.
constexpr uint32_t healthyMillis = 600000;

// Stored under the key "floor", written whole. 12 bytes, in the board's byte
// order:
//   0  u32 magic "MCF1"   4  u32 floor, a security version
//   8  u32 FNV-1a of bytes 0 to 7
// A later image keeps this record as it is and keeps anything new under
// another key: an image that cannot read the record runs as if it had none.
struct FloorRecord {
  uint32_t magic;
  uint32_t floor;
  uint32_t sum;
};
static_assert(sizeof(FloorRecord) == 12, "stored in flash as is");
static_assert(offsetof(FloorRecord, sum) == 8, "the sum covers the bytes before it");

// `Store` supplies Load load(FloorRecord&) and bool save(const FloorRecord&).
// Make one per boot, early: it reads the record once.
template <class Store>
class SecurityFloor {
  static constexpr uint32_t magic = 0x3146434d;  // MCF1
  Store& store_;
  const uint32_t compiled_;
  uint32_t stored_ = 0;      // 0: no floor
  bool unreadable_ = false;  // the store could not say what it holds
  bool tried_ = false;       // this boot has made its one write

public:
  SecurityFloor(Store& store, uint32_t compiled) : store_(store), compiled_(compiled) {
    FloorRecord r{};
    const Load found = store_.load(r);
    // A damaged record, erased flash included, is no floor, never one of
    // 0xFFFFFFFF. One the store could not read may hold a higher floor than
    // this image knows, so it reads as none too but is never written over.
    if (found == Load::Found && r.magic == magic && r.sum == checksum(r)) stored_ = r.floor;
    unreadable_ = found == Load::Failed;
  }

  static uint32_t checksum(const FloorRecord& r) {
    uint32_t h = 2166136261u;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&r);
    for (size_t i = 0; i < offsetof(FloorRecord, sum); ++i) h = (h ^ p[i]) * 16777619u;
    return h;
  }

  // The lowest security version a release may carry (UpdateRules::security).
  uint32_t effective() const { return stored_ > compiled_ ? stored_ : compiled_; }
  // This image is older than one that has proven healthy here.
  bool below() const { return stored_ > compiled_; }

  // From the loop. Once this image has proven healthy it raises the floor to
  // its own number, at most once per boot, never lowering it. An image below
  // the floor proves nothing. A write that fails is tried again next boot.
  // True from the moment this image has proven healthy this boot, after its
  // step on the floor, whether or not the store took the write: what the
  // image proved stands either way (BoxLock.h settles the other OTA slot).
  bool healthy(uint32_t uptimeMillis, unsigned sessionsDone) {
    if (tried_) return true;
    if (uptimeMillis < healthyMillis || !sessionsDone || below()) return false;
    tried_ = true;
    if (unreadable_ || stored_ == effective()) return true;
    FloorRecord r{magic, effective(), 0};
    r.sum = checksum(r);
    if (store_.save(r)) stored_ = r.floor;
    return true;
  }
};

}  // namespace mco_power
