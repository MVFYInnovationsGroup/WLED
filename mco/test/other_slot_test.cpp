// SPDX-License-Identifier: EUPL-1.2
// What a locked box does with the other OTA slot once its image has proven
// healthy: keep it when it holds a secure MCO image or nothing that can
// start, and erase it otherwise, so WLED's boot-loop swap can never land on
// an unlocked image. BoxLock.h only reads and erases the flash.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include "OtherSlot.h"

using namespace mco_power;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

namespace {

constexpr std::size_t markSize = sizeof(secureImageMark);

// The other slot as the box reads it: its bytes, what the image check says
// about them, and a read that fails where it is told to.
struct FakeSlot {
  std::vector<std::uint8_t> bytes;
  std::uint32_t length = 0;  // what the whole-image check reports
  bool verifies = true;
  long failAt = -1;          // a read that covers this offset fails
  int reads = 0;
  std::size_t largest = 0;
  bool read(std::uint32_t offset, std::uint8_t* to, std::size_t size) {
    ++reads;
    if (size > largest) largest = size;
    if (offset + size > bytes.size()) return false;
    if (failAt >= long(offset) && failAt < long(offset + size)) return false;
    std::memcpy(to, bytes.data() + offset, size);
    return true;
  }
  bool imageLength(std::uint32_t& out) {
    if (!verifies) return false;
    out = length;
    return true;
  }
};

// A slot of `size` bytes holding an image of `length` bytes, its mark (with
// its NUL) at `at` when at >= 0, and erased flash after it.
FakeSlot image(std::size_t length, long at, std::size_t size = 4096) {
  FakeSlot slot;
  slot.bytes.assign(size, 0xff);
  for (std::size_t i = 0; i < length; ++i) slot.bytes[i] = std::uint8_t(i * 7 + 1) & 0x7f;
  slot.bytes[0] = imageMagic;
  if (at >= 0) std::memcpy(slot.bytes.data() + at, secureImageMark, markSize);
  slot.length = std::uint32_t(length);
  return slot;
}

SlotHolds holds(FakeSlot& slot, std::size_t bufferSize = 64) {
  std::vector<std::uint8_t> buffer(bufferSize);
  return otherSlotHolds(slot, buffer.data(), buffer.size(), secureImageMark, markSize);
}

void secure_keeps_the_rest_erases() {
  CHECK(!eraseOtherSlot(SlotHolds::Secure));
  CHECK(!eraseOtherSlot(SlotHolds::NoImage));
  CHECK(eraseOtherSlot(SlotHolds::Other));
  // Failing safe: no rollback at all beats a rollback to an unlocked image.
  CHECK(eraseOtherSlot(SlotHolds::Unreadable));
  // The mark is text a build tool can find, ended by its NUL.
  CHECK(std::string(secureImageMark) == "mcoSecureImage" && markSize == 15);
}

void a_slot_that_cannot_start_is_left_alone() {
  // Erased flash, as after an erase or a slot never written: Arduino's
  // canRollBack() reads the first byte only, and this one starts no image.
  for (std::uint8_t first : {std::uint8_t(0xff), std::uint8_t(0x00), std::uint8_t(0xe8)}) {
    FakeSlot slot = image(1000, 100);
    slot.bytes[0] = first;
    CHECK(holds(slot) == SlotHolds::NoImage);
    // Nothing past the first byte is read, and the image is not checked.
    CHECK(slot.reads == 1 && slot.largest == 1);
  }
}

void the_mark_anywhere_in_the_image_is_secure() {
  const std::size_t length = 1000;
  for (std::size_t bufferSize : {markSize, markSize + 1, std::size_t(32), std::size_t(64), std::size_t(1024)}) {
    // Every place it can sit, across every boundary between two reads.
    for (std::size_t at = 1; at + markSize <= length; ++at) {
      FakeSlot slot = image(length, long(at));
      CHECK(holds(slot, bufferSize) == SlotHolds::Secure);
      CHECK(slot.largest <= bufferSize);
    }
  }
  // At the very end of the image.
  FakeSlot last = image(length, long(length - markSize));
  CHECK(holds(last) == SlotHolds::Secure);
}

void an_image_without_the_mark_is_other() {
  for (std::size_t bufferSize : {markSize, std::size_t(64), std::size_t(1024)}) {
    FakeSlot slot = image(3000, -1);
    CHECK(holds(slot, bufferSize) == SlotHolds::Other);
  }
  // The mark without its NUL, or cut short by the end of the image.
  FakeSlot longer = image(1000, 200);
  longer.bytes[200 + markSize - 1] = 'X';
  CHECK(holds(longer) == SlotHolds::Other);
  FakeSlot cut = image(1000, long(1000 - markSize + 1), 4096);
  CHECK(holds(cut) == SlotHolds::Other);
  // An image of the magic byte only.
  FakeSlot tiny = image(1, -1);
  CHECK(holds(tiny) == SlotHolds::Other);
}

// A stock image written over an older secure one leaves that image's tail,
// mark and all, after its own end. Only the image counts.
void a_mark_past_the_image_is_stale() {
  FakeSlot slot = image(1000, 2000);
  CHECK(holds(slot) == SlotHolds::Other);
  // The scan never reads past the image.
  FakeSlot watched = image(1000, 1500);
  watched.failAt = 1000;
  CHECK(holds(watched) == SlotHolds::Other);
}

void what_cannot_be_read_is_unreadable() {
  // The first byte.
  FakeSlot first = image(1000, 100);
  first.failAt = 0;
  CHECK(holds(first) == SlotHolds::Unreadable);
  // A read in the middle of the scan, before the mark is reached.
  FakeSlot middle = image(1000, 900);
  middle.failAt = 500;
  CHECK(holds(middle) == SlotHolds::Unreadable);
  // An image that does not check whole, mark or not.
  for (long at : {-1L, 100L}) {
    FakeSlot broken = image(1000, at);
    broken.verifies = false;
    CHECK(holds(broken) == SlotHolds::Unreadable);
  }
  // A length past the end of the slot.
  FakeSlot beyond = image(1000, -1, 1000);
  beyond.length = 5000;
  CHECK(holds(beyond) == SlotHolds::Unreadable);
  // No room to hold the mark: never a guess.
  FakeSlot fine = image(1000, 100);
  CHECK(holds(fine, markSize - 1) == SlotHolds::Unreadable);
  CHECK(otherSlotHolds(fine, nullptr, 64, secureImageMark, markSize) == SlotHolds::Unreadable);
  CHECK(otherSlotHolds(fine, fine.bytes.data(), 64, secureImageMark, 0) == SlotHolds::Unreadable);
}

}  // namespace

int main() {
  secure_keeps_the_rest_erases();
  a_slot_that_cannot_start_is_left_alone();
  the_mark_anywhere_in_the_image_is_secure();
  an_image_without_the_mark_is_other();
  a_mark_past_the_image_is_stale();
  what_cannot_be_read_is_unreadable();
  std::cout << "other_slot_test: 6 cases\n";
  return 0;
}
