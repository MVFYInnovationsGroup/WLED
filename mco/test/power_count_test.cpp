// SPDX-License-Identifier: EUPL-1.2
// The power-on count behind an owned box's recovery: only power-ons proven
// short count, and never the boot that is running.
#include <cstdlib>
#include <cstring>
#include <iostream>
#include "PowerCount.h"

using namespace mco_power;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

namespace {

// What NVS keeps between boots.
struct Flash {
  PowerRecord kept{};
  bool written = false, broken = false, full = false;
  int saves = 0;
  Load load(PowerRecord& out) {
    if (broken) return Load::Failed;
    if (!written) return Load::Empty;
    out = kept;
    return Load::Found;
  }
  bool save(const PowerRecord& r) {
    ++saves;
    if (full) return false;
    kept = r;
    written = true;
    return true;
  }
};
using Count = PowerCount<Flash>;

// One start of the board: what the image does once, early in each boot.
uint8_t boot(Flash& flash, bool powerOn) {
  Count count(flash);
  count.boot(powerOn);
  return count.count();
}
// A start that runs past the short window.
uint8_t bootAndLast(Flash& flash, bool powerOn) {
  Count count(flash);
  count.boot(powerOn);
  count.lasted();
  return count.count();
}

void counts_only_proven_short_power_ons() {
  {
    // Each power-on is known to be short only once the next boot finds its mark.
    Flash flash;
    CHECK(boot(flash, true) == 0);
    CHECK(boot(flash, true) == 1);
    CHECK(boot(flash, true) == 2);
    CHECK(boot(flash, true) == 3);
  }
  {
    // Two short, then a long one: the long one clears them.
    Flash flash;
    CHECK(boot(flash, true) == 0 && boot(flash, true) == 1);
    CHECK(bootAndLast(flash, true) == 0);
    CHECK(boot(flash, true) == 0 && boot(flash, true) == 1 && boot(flash, true) == 2);
  }
  {
    // Three proven: the count outlives its boot's short window, for whoever
    // reads it late, until it is cleared.
    Flash flash;
    CHECK(boot(flash, true) == 0 && boot(flash, true) == 1 && boot(flash, true) == 2);
    Count count(flash);
    CHECK(count.count() == 0); // nothing is read before boot()
    count.boot(true);
    CHECK(count.count() == powerOnsToRecover);
    count.lasted();
    CHECK(count.count() == powerOnsToRecover && flash.kept.count == 3 && flash.kept.pending == 0);
    count.clear();
    CHECK(count.count() == 0 && flash.kept.count == 0 && flash.kept.pending == 0);
    CHECK(boot(flash, true) == 0);
  }
  {
    // Kept but never cleared: the next boot finds no mark and starts again.
    Flash flash;
    CHECK(boot(flash, true) == 0 && boot(flash, true) == 1 && boot(flash, true) == 2);
    CHECK(bootAndLast(flash, true) == powerOnsToRecover);
    CHECK(boot(flash, true) == 0);
  }
}

void crash_reboot_clears_count() {
  Flash flash;
  CHECK(boot(flash, true) == 0 && boot(flash, true) == 1 && boot(flash, true) == 2);
  // A crash, an update or a restart command is not a power switch.
  CHECK(boot(flash, false) == 0);
  // That start was marked too: cut by the power, it was a short power-on.
  CHECK(boot(flash, true) == 1);
  CHECK(boot(flash, false) == 0 && boot(flash, false) == 0);
  CHECK(bootAndLast(flash, false) == 0 && boot(flash, true) == 0);
}

void boot_never_counts_itself() {
  Flash flash;
  {
    Count count(flash);
    count.boot(true);
    CHECK(count.count() == 0 && flash.kept.pending == 1 && flash.kept.count == 0);
  }
  for (uint8_t proven = 1; proven <= 3; ++proven) {
    Count count(flash);
    count.boot(true);
    // The boot that runs is marked, never counted.
    CHECK(count.count() == proven && flash.kept.count == proven && flash.kept.pending == 1);
  }
  // A short window that passed clears the mark, so nothing counts this boot.
  {
    Count count(flash);
    count.boot(true);
    count.lasted();
    CHECK(flash.kept.pending == 0);
  }
  CHECK(boot(flash, true) == 0);
  // The count saturates instead of wrapping to nothing.
  for (int i = 0; i < 300; ++i) boot(flash, true);
  CHECK(boot(flash, true) == 255);
}

void damaged_store_is_zero() {
  Flash good;
  CHECK(boot(good, true) == 0 && boot(good, true) == 1 && boot(good, true) == 2 && boot(good, true) == 3);
  // One changed bit anywhere is no count and no mark, never three or more.
  for (size_t at = 0; at < sizeof(PowerRecord); ++at)
    for (int bit = 0; bit < 8; ++bit) {
      Flash bad = good;
      reinterpret_cast<uint8_t*>(&bad.kept)[at] ^= uint8_t(1 << bit);
      CHECK(boot(bad, true) == 0);
      CHECK(boot(bad, true) == 1); // and it counts again from there
    }
  // A record that is whole but says what no box writes.
  for (uint8_t pending : {uint8_t(2), uint8_t(255)}) {
    Flash odd = good;
    odd.kept.pending = pending;
    odd.kept.sum = PowerCount<Flash>::checksum(odd.kept);
    CHECK(boot(odd, true) == 0);
  }
  {
    Flash odd = good;
    odd.kept.spare[1] = 1;
    odd.kept.sum = PowerCount<Flash>::checksum(odd.kept);
    CHECK(boot(odd, true) == 0);
  }
  // Unreadable storage counts nothing.
  Flash broken = good;
  broken.broken = true;
  CHECK(boot(broken, true) == 0);
  // A mark that could not be written proves nothing either.
  Flash full = good;
  full.full = true;
  CHECK(boot(full, true) == 0);
}

}  // namespace

int main() {
  counts_only_proven_short_power_ons();
  crash_reboot_clears_count();
  boot_never_counts_itself();
  damaged_store_is_zero();
  std::cout << "power count ok\n";
}
