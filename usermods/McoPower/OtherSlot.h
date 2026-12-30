// SPDX-License-Identifier: EUPL-1.2
#pragma once
// What a locked box keeps in its other OTA slot. Portable, so the host tests
// run this exact code; BoxLock.h only reads and erases the flash.
//
// WLED's boot-loop handling starts the other slot whenever Update.canRollBack()
// says it can (util.cpp:1130-1135 at 54ad04bd), and Arduino-ESP32 asks only
// whether the slot's first byte starts an image (Updater.cpp:60-73,138-151 in
// 3.3.9). After a first install over USB, which leaves that slot as it was, or
// after a stock web update, it can hold stock WLED or another unlocked image.
// So once this image has proven healthy (SecurityFloor), the other slot keeps
// only a secure MCO image. Anything else is erased, which leaves nothing to
// roll back to. That fails safe: no rollback beats an unlocked one.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mco_power {

// Compiled into secure images only (BoxLock.h), and found with its NUL.
// mco/build.py's verify_image requires it in a secure image and refuses it in
// every other one, so a cloud image, which shares a secure image's release
// name, never passes for one.
constexpr char secureImageMark[] = "mcoSecureImage";

// The first byte of an ESP image (esp_app_format.h, ESP_IMAGE_HEADER_MAGIC).
constexpr uint8_t imageMagic = 0xe9;

// What the other slot holds, as far as the box can read it.
enum class SlotHolds : uint8_t {
  NoImage,     // its first byte starts no image, so nothing can start it
  Secure,      // an image that checks whole and carries the mark
  Other,       // an image without the mark
  Unreadable,  // a read failed, or the image does not check whole
};

constexpr bool eraseOtherSlot(SlotHolds holds) {
  return holds == SlotHolds::Other || holds == SlotHolds::Unreadable;
}

// `Slot` supplies
//   bool read(uint32_t offset, uint8_t* to, size_t size)  bytes of the slot
//   bool imageLength(uint32_t& length)  the length of the image it holds,
//                                       false when the image does not check whole
// The mark counts only inside the image: a stock image written over an older
// secure one leaves that one's tail, mark included, after its own end.
// `buffer` holds at least one mark; reads are never larger than `bufferSize`.
template <class Slot>
SlotHolds otherSlotHolds(Slot& slot, uint8_t* buffer, size_t bufferSize, const char* mark, size_t markSize) {
  if (!buffer || !mark || !markSize || bufferSize < markSize) return SlotHolds::Unreadable;
  if (!slot.read(0, buffer, 1)) return SlotHolds::Unreadable;
  if (buffer[0] != imageMagic) return SlotHolds::NoImage;
  uint32_t length = 0;
  if (!slot.imageLength(length)) return SlotHolds::Unreadable;
  // Each read follows the last markSize - 1 bytes of the one before, so a
  // mark that spans two reads is found too.
  size_t kept = 0;
  for (uint32_t offset = 0; offset < length;) {
    const size_t room = bufferSize - kept;
    const size_t want = length - offset < room ? size_t(length - offset) : room;
    if (!slot.read(offset, buffer + kept, want)) return SlotHolds::Unreadable;
    offset += uint32_t(want);
    const size_t have = kept + want;
    for (size_t i = 0; i + markSize <= have; ++i)
      if (!memcmp(buffer + i, mark, markSize)) return SlotHolds::Secure;
    kept = have < markSize - 1 ? have : markSize - 1;
    memmove(buffer, buffer + have - kept, kept);
  }
  return SlotHolds::Other;
}

}  // namespace mco_power
