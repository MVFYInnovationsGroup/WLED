// SPDX-License-Identifier: EUPL-1.2
#pragma once
#include <stdint.h>

namespace mco_frame {

// One app-owned page covers at most 100 steps. Only the active page is
// loaded into WLED's playlist buffer. Durations are deciseconds on disk
// and milliseconds in RAM (54ad04bd playlist.cpp:7-19,65-102).
constexpr uint8_t maxPages = 41;
constexpr uint32_t maxPageTicks = 100U * 42949670U;
constexpr unsigned maxBytes = 2 + maxPages * (sizeof(":250,4294967000,ffffffff") - 1);

// Seconds between NTP requests. A frame group or a one-time date needs a
// clock that has not drifted far since the last answer; everything else
// keeps WLED's own interval. A failed lookup pauses by (interval - 300 s)
// (ntp.cpp), so the fast interval must stay above 300.
constexpr uint32_t fastNtpSeconds = 600;
static_assert(fastNtpSeconds > 300, "a failed lookup subtracts 300 s");

constexpr uint32_t ntpPollSeconds(bool grouped, bool dated, uint32_t stock) {
  return grouped || dated ? fastNtpSeconds : stock;
}

struct Page {
  uint8_t slot;
  uint32_t ticks;
  uint32_t checksum;
};

struct Position {
  uint8_t page;
  uint32_t tick;
};

inline bool number(const char*& s, uint32_t limit, uint32_t& out) {
  if (*s < '1' || *s > '9') return false;
  out = 0;
  do {
    const uint32_t digit = *s++ - '0';
    if (out > (limit - digit) / 10) return false;
    out = out * 10 + digit;
  } while (*s >= '0' && *s <= '9');
  return *s++ == ',';
}

inline uint32_t appendByte(uint32_t value, uint8_t b) {
  return (value ^ b) * 16777619U;
}

// FNV-1a over (preset byte, little-endian duration in ticks). A check
// against stale timing data, never an authentication mechanism.
struct Fingerprint {
  uint64_t ticks = 0;
  uint32_t checksum = 2166136261U;

  bool add(uint32_t id, uint32_t length) {
    if (!id || id > 250 || !length || length > 42949670U) return false;
    ticks += length;
    checksum = appendByte(checksum, static_cast<uint8_t>(id));
    for (unsigned shift = 0; shift < 32; shift += 8) {
      checksum = appendByte(checksum, static_cast<uint8_t>(length >> shift));
    }
    return true;
  }

  bool matches(const Page& page) const {
    return ticks == page.ticks && checksum == page.checksum;
  }
};

struct Plan {
  Page pages[maxPages];
  uint64_t ticks;
  uint8_t count;

  int index(int slot) const {
    for (uint8_t i = 0; i < count; ++i) {
      if (pages[i].slot == slot) return i;
    }
    return -1;
  }

  // Parse into a temporary Plan, then publish the complete valid value.
  // Empty explicitly disables. A missing or malformed field never does.
  bool parse(const char* s) {
    count = 0;
    ticks = 0;
    if (!s) return false;
    if (!*s) return true;
    if (*s++ != '1') return false;
    do {
      uint32_t slot, length;
      if (count == maxPages || *s++ != ':' ||
          !number(s, 250, slot) || index(slot) >= 0 ||
          !number(s, maxPageTicks, length)) return false;
      uint32_t hash = 0;
      for (int i = 0; i < 8; ++i) {
        const char digit = *s++;
        hash <<= 4;
        if (digit >= '0' && digit <= '9') hash |= digit - '0';
        else if (digit >= 'a' && digit <= 'f') hash |= digit - 'a' + 10;
        else return false;
      }
      pages[count++] = {static_cast<uint8_t>(slot), length, hash};
      ticks += length;
    } while (*s);
    return true;
  }

  uint8_t next(uint8_t i) const {
    return count == 1 ? 0 : pages[(i + 1) % count].slot;
  }

  // WLED increments repeat on load, then decrements at step 0.
  // See 54ad04bd playlist.cpp:115-146,158-174.
  template<class Entry>
  bool valid(uint8_t i, const Entry* steps, unsigned len,
             unsigned repeat, unsigned end, unsigned options) const {
    if (i >= count || !steps || !len || len > 100 || options ||
        (count == 1 ? repeat != 0 : repeat != 1 && repeat != 2) ||
        end != next(i)) return false;
    Fingerprint fp;
    for (unsigned j = 0; j < len; ++j) {
      const Entry& step = steps[j];
      if (step.tr || step.dur % 100 || index(step.preset) >= 0 ||
          !fp.add(step.preset, step.dur / 100)) return false;
    }
    return fp.matches(pages[i]);
  }

  Position position(uint64_t utcTicks) const {
    if (ticks) {
      uint64_t phase = utcTicks % ticks;
      for (uint8_t i = 0; i < count; ++i) {
        if (phase < pages[i].ticks) return {i, static_cast<uint32_t>(phase)};
        phase -= pages[i].ticks;
      }
    }
    return {maxPages, 0}; // disabled
  }
};

template<class Entry>
inline int stepAt(const Entry* steps, unsigned len, uint32_t tick) {
  for (unsigned j = 0; j < len; ++j) {
    const uint32_t hold = steps[j].dur / 100;
    if (tick < hold) return static_cast<int>(j);
    tick -= hold;
  }
  return -1;
}

inline bool eligible(bool synced, bool on, bool nightlight, bool realtime,
                     bool nested, bool manualAdvance) {
  return synced && on && !nightlight && !realtime && !nested && !manualAdvance;
}

} // namespace mco_frame
