// SPDX-License-Identifier: EUPL-1.2
#pragma once

#include "TimerStorage.h"
#include <stdio.h>
#include <initializer_list>

namespace mco_power {

// Pinned 54ad04bd bus_manager.cpp:172–207,368–406. A custom channel
// layout can expose just one RGB component as "RGB". A per-pixel override
// can also change the physical order without changing the bus order.
template<class OrderMap>
inline bool fixedOrder(const OrderMap& map, uint32_t first, uint32_t stop) {
  for (unsigned i = 0; i < map.count(); ++i) {
    const auto* m = map.get(i);
    if (!m || (m->start < stop && first < uint32_t(m->start) + m->len)) return false;
  }
  return true;
}

// The section's physical output is part of the preview and timer guard.
// Changing the pin, chip or wiring cannot silently transfer a pending action.
struct Output {
  uint16_t start = 0, length = 0, skip = 0;
  uint8_t type = 0, order = 0, white = 0, pins[2]{255,255};
  bool reversed = false, correctWB = false, cctFromRgb = false;
  // Canonical order across every bus in a whole-run target, including
  // buses beyond the first, so unchanged total length is insufficient.
  uint64_t extend(uint64_t hash) const {
    for (uint16_t word : {start, length, skip, uint16_t(type), uint16_t(order), uint16_t(white),
        uint16_t(pins[0]), uint16_t(pins[1]), uint16_t(reversed), uint16_t(correctWB), uint16_t(cctFromRgb)})
      hash = (hash ^ word) * 1099511628211ULL;
    return hash;
  }
  bool same(const Output& b) const {
    return start == b.start && length == b.length && skip == b.skip && type == b.type &&
        order == b.order && white == b.white && reversed == b.reversed &&
        correctWB == b.correctWB && cctFromRgb == b.cctFromRgb &&
        pins[0] == b.pins[0] && pins[1] == b.pins[1];
  }
};

// Logical lighting controls only. Neither a preset ID nor any untrusted
// JSON can reach WLED's preset/configuration machinery over this channel.
struct State {
  uint64_t route = 14695981039346656037ULL;
  uint32_t colors[3]{};
  uint32_t custom = 0;
  Zone zone{};
  Output output{};
  uint16_t count = 0;
  uint8_t master = 0, level = 0, channels = 0, temperature = 0;
  uint8_t effect = 0, palette = 0, speed = 0, intensity = 0, preset = 0;
  bool reversed = false, on = true;
  // A pending sync retry or global fade can pass while the section itself
  // stays unchanged. This is a momentary write guard, outside same().
  bool writable = true;
  bool describes(const Zone& requested) const {
    return zone.same(requested) && master && count && level &&
        (zone.present() ? count == zone.length && zone.stop() <= 65535 : on);
  }
  bool same(const State& b) const {
    return route == b.route && on == b.on && zone.same(b.zone) && output.same(b.output) &&
        custom == b.custom && count == b.count && master == b.master && level == b.level &&
        channels == b.channels && temperature == b.temperature && reversed == b.reversed &&
        effect == b.effect && palette == b.palette && speed == b.speed &&
        intensity == b.intensity && preset == b.preset && !memcmp(colors,b.colors,sizeof(colors));
  }
};

// Longest status is under 90 bytes with a 32-bit epoch, bounds and flags.
// The reply buffer also carries the 32-character command id and a space.
using Text = char[96];
class Lighting {
protected:
  struct Timer {
    State prior{};
    Options options{};
    uint64_t due = 0;
    Action action = Action::View;
    bool keep = false;
  };
  Timer timers[8]{};
  // The relay has one outstanding review per board, even with eight timers.
  State before{};
  char proof[33]{};
  uint64_t validUntil = 0;

  TimerStorage* store = nullptr;
  uint8_t binding[16]{};
  bool restoring = false, uncertain = false, suspended = false;
  uint8_t resumed = 0, skipped = 0, restoredCount = 0;
  uint64_t lastUtc = 0;

  static bool status(Text& text, const State& s, const Timer* timer) {
    const char* pending = !timer ? "none" : timer->action == Action::End ? "end" :
        timer->action == Action::Look ? "look" : "level";
    const char* keep = timer && timer->keep ? " keep" : "";
    const int n = snprintf(text, sizeof(text), "LIGHT %u %u %u %u %u %08lx %lu %s%s",
      unsigned(s.master), unsigned(s.count), unsigned(s.channels), unsigned(s.level),
      unsigned(s.temperature), (unsigned long)s.colors[0],
      timer ? (unsigned long)(timer->due/1000) : 0ul, pending, s.zone.present() ? "" : keep);
    if (n <= 0 || size_t(n) >= sizeof(text)) return false;
    if (!s.zone.present()) return true;
    const int extra = snprintf(text + n, sizeof(text) - n, " Z%u:%u:%u %u %u%s",
      unsigned(s.zone.id), unsigned(s.zone.start), unsigned(s.zone.length),
      unsigned(s.on), unsigned(s.reversed), keep);
    return extra > 0 && size_t(extra) < sizeof(text) - n;
  }

  // If removal cannot be confirmed, abandon durable execution for this
  // boot. A failed erase must not turn into an apparently clean readback.
  void quarantine() {
    validUntil = 0;
    restoring = false;
    for (auto& t : timers) if (t.keep) t.due = 0;
    uint8_t byte = 0;
    size_t size = 0;
    uncertain = !store->save(&byte, 0) || !store->load(&byte, 1, size) || size;
    store = nullptr;
  }

  bool commit(Timer* adding = nullptr) {
    TimerImage image;
    if (image.replace(*store, timers, binding)) return true;
    if (adding) {
      // A full partition can refuse an addition without touching the old
      // blob. Keep those siblings, even when no more timers fit.
      adding->due = 0;
      if (image.matches(*store, timers, binding) || image.replace(*store, timers, binding))
        return false;
    }
    quarantine();
    return false;
  }

  // WLED clears the global currentPreset on a segment edit (54ad04bd
  // led.cpp:156–168). Advance only this expected metadata change on other
  // slots. All section settings must still match on their next live read.
  bool edited(const State& prior) {
    if (!prior.zone.present() || !prior.preset) return false;
    bool dirty = false;
    for (auto& t : timers) {
      if (!t.due || t.prior.preset != prior.preset) continue;
      t.prior.preset = 0;
      dirty |= t.keep;
    }
    return dirty;
  }

  template<class Write, class Read, class Clock>
  void service(uint64_t now, bool safe, Write write, Read read, Clock clock, bool online = true) {
    // A boot snapshot is only a candidate. No readback or actuation
    // before a trusted clock, and no recovery grace after its deadline.
    if (restoring && !now) return;
    if (!safe || (!now && online && !suspended)) { invalidate(); return; }
    // A network loss cannot discard a kept timer before a power cut.
    // When recent NTP trust runs out, continue checking the live state
    // but require a new trusted clock strictly BEFORE the deadline.
    if (!online || !now) validUntil = 0;
    const bool boot = restoring;
    bool dirty = false;
    uint64_t deadline[8]{};
    for (unsigned i = 0; i < 8; ++i) {
      Timer& t = timers[i];
      if (!t.due) continue;
      State live{};
      const auto& zone = t.prior.zone;
      const bool timely = !now || ((!(restoring || suspended) || now < t.due) &&
          now <= t.due + 3000 && now + uint64_t(t.options.minutes)*60000 >= t.due &&
          (!t.keep || now >= lastUtc));
      bool valid = (t.keep || online) && timely &&
          read(zone, live) && live.describes(zone) && live.same(t.prior);
      if (valid && now && (restoring || suspended)) {
        const uint64_t validated = clock();
        valid = validated >= now && validated < t.due;
      }
      if (valid && (now < t.due || !live.writable)) continue;
      if (valid) deadline[i] = t.due + 3000;
      if (before.zone.same(zone)) validUntil = 0;
      t.due = 0;
      dirty |= t.keep;
    }
    restoring = false;
    suspended = !now && waiting();
    if (now) lastUtc = now;
    // Coalesce all stale and due slots, including the expected preset
    // reset on siblings, into one verified removal BEFORE any light write.
    for (unsigned i = 0; i < 8; ++i) {
      if (!deadline[i]) continue;
      const auto& t = timers[i];
      if (t.action != Action::Level || t.options.level != t.prior.level) dirty |= edited(t.prior);
    }
    if (dirty && !commit()) {
      if (boot) skipped = restoredCount;
      return;
    }
    if (boot) {
      for (const auto& t : timers) if (t.due) ++resumed;
      skipped = restoredCount - resumed;
    }
    uint8_t cleared = 0;
    for (unsigned i = 0; i < 8; ++i) {
      if (!deadline[i]) continue;
      Timer& t = timers[i];
      const auto& zone = t.prior.zone;
      if (cleared && t.prior.preset == cleared) t.prior.preset = 0;
      State live{};
      if (!read(zone, live) || !live.describes(zone) || !live.same(t.prior) || !live.writable) continue;
      const uint64_t after = clock();
      if (after < now || after > deadline[i]) continue;
      if (write(zone, t.action, t.options) && live.preset && zone.present() &&
          (t.action != Action::Level || t.options.level != live.level)) cleared = live.preset;
    }
  }

public:
  // Attach once at boot. Deserialization never touches a strip, reads WLED
  // settings or arms a timer. The first trusted service pass does that.
  bool begin(TimerStorage* storage, const uint8_t (&id)[16]) {
    if (store || uncertain || waiting()) return false;
    // An unavailable partition may still hold a pending timer. Refuse to
    // report a clean slate or accept conflicting edits until a fresh boot.
    if (!storage) { uncertain = true; return false; }
    store = storage;
    memcpy(binding, id, sizeof(binding));
    TimerImage image;
    size_t size = 0;
    if (!store->load(image.bytes, image.capacity, size) ||
        (size && !image.decode(timers, binding, size))) {
      quarantine();
      return false;
    }
    restoring = size != 0;
    for (const auto& t : timers) if (t.due) ++restoredCount;
    return true;
  }
  bool persistent() const { return store && store->available(); }
  // An existing record must remain visible and cancellable when space
  // for *new* records is exhausted.
  bool supportsTimers() const {
    if (persistent()) return true;
    for (const auto& t : timers) if (t.due && t.keep) return true;
    return false;
  }
  bool awaitingClock() const { return restoring; }
  uint8_t resumedTimers() const { return resumed; }
  uint8_t skippedTimers() const { return skipped; }
  bool waiting() const {
    for (const auto& t : timers) if (t.due) return true;
    return false;
  }
  bool invalidate() {
    validUntil = 0;
    suspended = false;
    if (restoring) skipped = restoredCount;
    restoring = false;
    bool dirty = false;
    for (auto& t : timers) {
      if (t.due && t.keep) dirty = true;
      t.due = 0;
    }
    return !uncertain && (!dirty || commit());
  }

  template<class Write>
  void tick(uint64_t now, bool safe, const State& live, Write write) {
    service(now, safe,
      [&](const Zone&, Action action, const Options& options) { return write(action, options); },
      [&](const Zone&, State& state) { state = live; return true; }, [=] { return now; });
  }

  template<class Write, class Read>
  bool execute(const Command& c, uint64_t now, const State& live, Text& text,
               Write write, Read read) {
    const auto expires = validUntil;
    validUntil = 0;
    if (uncertain || restoring || suspended || !c.lighting() || !now || !live.describes(c.zone)) return false;
    if (c.keep && (!persistent() || !c.options.minutes || c.options.minutes > 1440 ||
        (c.action != Action::End && c.action != Action::Level && c.action != Action::Look))) return false;
    Timer* owned = nullptr;
    Timer* empty = nullptr;
    for (auto& t : timers) {
      if (!t.due) { empty = &t; continue; }
      const Zone& other = t.prior.zone;
      if (other.same(c.zone)) owned = &t;
      // A controller-wide timer and a section can never manage each other.
      else if (!c.zone.present() || !other.present() || c.zone.id == other.id ||
               c.zone.overlaps(other.start, other.stop())) return false;
    }
    if (c.action == Action::View) {
      before = live;
      validUntil = now + 30000;
      memcpy(proof, c.id, sizeof(proof));
      return status(text, live, owned);
    }
    if (now >= expires || now + 30000 < expires || strcmp(proof,c.proof) || !before.same(live)) return false;
    if (!live.on && c.action != Action::Start) return false;
    if (c.action == Action::Cancel) {
      if (!owned) return false;
      owned->due = 0;
      return (!owned->keep || commit()) && status(text, live, nullptr);
    }
    if (owned || !live.writable) return false;
    const Options& opt = c.options;
    if (c.action == Action::Start) {
      if (!c.zone.present() || live.on || opt.minutes) return false;
    }
    if (c.action == Action::Look) {
      if (opt.temperature != 256 && (live.channels & 6) != 6) return false;
      for (auto color : opt.colors) if ((color & 255) && !(live.channels & 2)) return false;
    }
    if (opt.minutes) {
      if (!empty) return false;
      empty->due = now + uint64_t(opt.minutes)*60000;
      empty->prior = live;
      empty->action = c.action;
      empty->options = opt;
      empty->keep = c.keep;
      if (c.keep) {
        if (!commit(empty)) return false;
        lastUtc = now;
      }
      return status(text, live, empty);
    }
    if ((c.action == Action::End && !c.zone.present()) || !write(c.action, opt)) return false;
    State result{};
    if (!read(result) || !result.describes(c.zone)) return false;
    if (c.zone.present()) {
      if (result.master != live.master || result.on != (c.action != Action::End) ||
          result.reversed != live.reversed || !result.output.same(live.output) ||
          result.level != (opt.level ? opt.level : live.level)) return false;
      if (!result.preset && edited(live) && !commit()) return false;
    }
    return status(text, result, nullptr);
  }
};

// Both reads and writes use the same exact section under WLED's JSON lock.
class LightBank : public Lighting {
public:
  // A power check must always report the actual master state, including
  // when timer storage is unavailable. An explicit Off also retires any
  // pending timers. Invalidate before writing, or after a no-op Off.
  template<class Read, class Write>
  Result power(Gate& gate, const Command& c, uint64_t now, bool safe, Read read, Write write) {
    bool changed = false, cleared = false;
    const auto result = gate.apply(c, now, safe, read, [&](bool on) {
      changed = true;
      if (!on) cleared = invalidate();
      write(on);
    });
    if (c.action == Action::Off && result == Result::Off && !(changed ? cleared : invalidate()))
      return Result::Busy;
    return result;
  }

  template<class Write, class Read>
  void tick(uint64_t now, bool safe, Write write, Read read) {
    service(now, safe, write, read, [=] { return now; });
  }

  template<class Write, class Read, class Clock>
  void tick(uint64_t now, bool safe, Write write, Read read, Clock clock, bool online = true) {
    service(now, safe, write, read, clock, online);
  }

  template<class Write, class Read>
  bool execute(const Command& c, uint64_t now, Text& text, Write write, Read read) {
    State live{};
    if (!now || restoring || suspended || uncertain || !read(c.zone, live)) {
      validUntil = 0;
      return false;
    }
    return Lighting::execute(c, now, live, text,
        [&](Action a, const Options& opt) { return write(c.zone, a, opt); },
        [&](State& state) { return read(c.zone, state); });
  }
};
static_assert(sizeof(LightBank) <= 1024, "Bound cloud lighting's static RAM");

} // namespace mco_power
