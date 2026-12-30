// SPDX-License-Identifier: EUPL-1.2
#pragma once

#include "Protocol.h"

namespace mco_power {

// One atomic replacement for the board, never a key per timer. Empty means
// "no timers" on load and "erase only our key" on save.
struct TimerStorage {
  virtual bool load(void* data, size_t capacity, size_t& size) = 0;
  virtual bool save(const void* data, size_t size) = 0;
  virtual bool available() const { return true; }
  virtual ~TimerStorage() = default;
};

// Versioned, little-endian fields. No raw C++ structs, padding, pointers,
// credentials, approval IDs or untrusted strings enter the record.
class TimerImage {
  enum class Mode { Encode, Decode, Compare };
  Mode mode = Mode::Encode;
  size_t pos = 0, limit = 0;
  bool ok = true;

  template<class T>
  void field(T& value) {
    if (!ok || pos + sizeof(T) > limit) { ok = false; return; }
    if (mode == Mode::Decode) value = 0;
    for (size_t i = 0; i < sizeof(T); ++i) {
      uint8_t& byte = bytes[pos++];
      if (mode == Mode::Decode) value |= T(uint64_t(byte) << (8*i));
      else if (mode == Mode::Encode) byte = uint8_t(value >> (8*i));
      else if (byte != uint8_t(value >> (8*i))) ok = false;
    }
  }
  void flag(bool& b) {
    uint8_t value = b;
    field(value);
    if (value > 1) ok = false;
    b = value == 1;
  }

  template<class Timer>
  void slot(Timer& t) {
    field(t.due);
    uint8_t kind = t.action == Action::End ? 1 : t.action == Action::Level ? 2 :
                   t.action == Action::Look ? 3 : 0;
    field(kind);
    if (kind < 1 || kind > 3) { ok = false; return; }
    t.action = kind == 1 ? Action::End : kind == 2 ? Action::Level : Action::Look;
    auto& o = t.options;
    field(o.minutes); field(o.level); field(o.motion); field(o.speed); field(o.intensity);
    field(o.temperature);
    for (auto& color : o.colors) field(color);
    auto& s = t.prior;
    field(s.zone.id); field(s.zone.start); field(s.zone.length);
    auto& output = s.output;
    field(output.start); field(output.length); field(output.skip);
    field(output.type); field(output.order); field(output.white);
    field(output.pins[0]); field(output.pins[1]);
    flag(output.reversed); flag(output.correctWB); flag(output.cctFromRgb);
    field(s.route);
    field(s.count); field(s.master); field(s.level); field(s.channels); field(s.temperature);
    field(s.effect); field(s.palette); field(s.speed); field(s.intensity); field(s.preset);
    flag(s.on); flag(s.reversed);
    field(s.custom);
    for (auto& color : s.colors) field(color);
    if (!o.minutes || o.minutes > 1440 || (t.due) < 1704067200000ULL + uint64_t(o.minutes)*60000 ||
        t.due / 1000 > UINT32_MAX || !s.describes(s.zone) || !s.on ||
        (!s.zone.present() && (s.zone.id || s.zone.start)) ||
        (s.channels != 1 && s.channels != 3 && s.channels != 7) ||
        (kind != 1 && !o.level) || o.motion > 11 || o.temperature > 256 ||
        (kind == 3 && (!o.colors[0] || (o.temperature < 256 && s.channels != 7) ||
         (s.channels == 1 && ((o.colors[0] | o.colors[1] | o.colors[2]) & 255))))) ok = false;
  }

  static uint32_t checksum(const uint8_t* data, size_t size) {
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < size; ++i) {
      crc ^= data[i];
      for (unsigned bit = 0; bit < 8; ++bit)
        crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
    }
    return ~crc;
  }

  template<class Timer, size_t N>
  bool transfer(Timer (&timers)[N], const uint8_t (&binding)[16], Mode operation, size_t size) {
    mode = operation;
    pos = 0;
    ok = true;
    limit = size;
    if (size > sizeof(bytes) || size < 25) return false;
    uint32_t version = 0x0154434d; // MCT, version 1
    field(version);
    if (version != 0x0154434d) return false;
    for (auto id : binding) field(id);
    if (memcmp(bytes + 4, binding, sizeof(binding))) return false;
    uint8_t count = 0;
    for (auto& t : timers) if (t.due && t.keep) ++count;
    field(count);
    if (!count || count > N) return false;
    for (size_t i = 0; i < N; ++i) {
      auto& t = timers[i];
      if (mode == Mode::Decode) {
        if (i >= count) break;
        t.keep = true;
      } else if (!t.due || !t.keep) continue;
      slot(t);
      if (!ok) return false;
      if (mode == Mode::Decode) {
        const Zone& z = t.prior.zone;
        for (size_t j = 0; j < i; ++j) {
          const Zone& other = timers[j].prior.zone;
          if (!z.present() || !other.present() || z.id == other.id ||
              z.overlaps(other.start, other.stop())) return false;
        }
      }
    }
    const uint32_t expected = checksum(bytes, pos);
    uint32_t stored = expected;
    field(stored);
    return ok && stored == expected && (mode == Mode::Encode || pos == size);
  }

public:
  static constexpr size_t capacity = 768;
  uint8_t bytes[capacity];

  template<class Timer, size_t N>
  bool decode(Timer (&timers)[N], const uint8_t (&binding)[16], size_t size) {
    return transfer(timers, binding, Mode::Decode, size);
  }

  template<class Timer, size_t N>
  bool matches(TimerStorage& store, Timer (&timers)[N], const uint8_t (&binding)[16]) {
    size_t read = 0;
    if (!store.load(bytes, capacity, read)) return false;
    for (const auto& t : timers) if (t.due && t.keep)
      return read && transfer(timers, binding, Mode::Compare, read);
    return !read;
  }

  template<class Timer, size_t N>
  bool replace(TimerStorage& store, Timer (&timers)[N], const uint8_t (&binding)[16]) {
    bool any = false;
    for (const auto& t : timers) if (t.due && t.keep) any = true;
    if (any && !transfer(timers, binding, Mode::Encode, capacity)) return false;
    const size_t size = any ? pos : 0;
    size_t read = 0;
    // Never let the encoder's buffer double as a successful readback.
    if (!store.save(bytes, size)) return false;
    memset(bytes, 0, size);
    return store.load(bytes, capacity, read) && size == read &&
        (!any || transfer(timers, binding, Mode::Compare, read));
  }
};

} // namespace mco_power
