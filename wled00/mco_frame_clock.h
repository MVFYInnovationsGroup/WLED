// SPDX-License-Identifier: EUPL-1.2
#pragma once
#include <atomic>
#include <cstring>
#if defined(ESP32)
#include <esp_timer.h>
#endif
#include "mco_frame_plan.h"

namespace mco_frame {

// ntpLastSyncTime also changes on DNS failures. Use an independent
// monotonic timestamp for responses, including across millis() rollover.
inline std::atomic<uint32_t>& responseStamp() {
  static std::atomic<uint32_t> stamp{0};
  return stamp;
}

inline std::atomic<uint32_t>& responses() {
  static std::atomic<uint32_t> count{0};
  return count;
}

inline uint32_t uptimeSeconds() {
  return static_cast<uint32_t>(esp_timer_get_time() / 1000000ULL) + 1;
}

inline void recordResponse() {
  responseStamp().store(uptimeSeconds());
  responses().fetch_add(1);
}

inline bool recentResponse(uint32_t seconds) {
  const auto last = responseStamp().load();
  return last && uptimeSeconds() - last <= seconds;
}

// 54ad04bd ntp.cpp:308-326 compensates for network transit and sets the
// UTC Toki clock. API time and unicast UDP time are not equivalent.
inline bool synced() {
  return ntpEnabled && toki.getTimeSource() == TOKI_TS_NTP && recentResponse(20u * 60u);
}

inline void writeTracking(JsonObject root);

inline void writeInfo(JsonObject root) {
#ifdef MCO_UPDATE_BUILD
  // Public build identity for post-reboot confirmation. Never a credential.
  root[F("mcoBuild")] = F(MCO_UPDATE_BUILD);
#endif
  const bool ready = synced();
  root[F("mcoFrame")] = ready ? 2 : 1;
  // Previous frame clocks only accepted one section. Keep NTP readiness
  // independent so clients can also identify this capability during boot.
  root[F("mcoJoined")] = 1;
  if (ready) {
    const Toki::Time now = toki.getTime();
    JsonArray time = root.createNestedArray(F("mcoUtc"));
    time.add(now.sec);
    time.add(now.ms);
    writeTracking(root);
  }
}

// An override is RAM-only and expires even if the phone disappears. Use
// monotonic time for the timeout so a clock correction cannot prolong it.
struct Hold {
  std::atomic<uint32_t> since{0}, version{0};
  std::atomic<bool> changed{false};
  Position target{};

  uint32_t remaining() const {
    const uint32_t start = since.load();
    const uint32_t age = uptimeSeconds() - start;
    return start && age < 900 ? 900 - age : 0;
  }

  void release() {
    if (since.exchange(0)) {
      version.fetch_add(1);
      changed.store(true);
    }
  }
};

struct Config {
  Plan plan{};
  Hold hold{};
  char text[maxBytes]{};
  std::atomic<uint32_t> occupied[8]{};
  std::atomic<uint32_t> painted{0}; // Page, step within page and frame preset.
  std::atomic<uint32_t> requestedAt{0};
  std::atomic<bool> pending{false};
  uint32_t generation = 0;

  // The asynchronous JSON handler may update the plan concurrently.
  // This is just a quick filter. Recheck the slot under WLED's JSON lock
  // before ever accessing the plan or any dynamically loaded entries.
  bool includes(int slot) const {
    return slot >= 1 && slot <= 250 &&
        (occupied[slot >> 5].load() & (1U << (slot & 31)));
  }

  Position position(uint64_t now) {
    if (hold.remaining()) return hold.target;
    hold.release();
    return plan.position(now);
  }
};

inline Config& settings() {
  static Config cfg{};
  return cfg;
}

// A frame group is configured when the plan lists at least one page.
// Read without the JSON lock that configure() holds while it writes the
// plan: a tolerated race, since a one-byte count read early or late only
// moves the next NTP request.
inline bool grouped() {
  return settings().plan.count != 0;
}

// Seconds between NTP requests. The caller passes the stock interval and
// whether any one-time date is set (mco_dates::any), so this header need not
// know the Timer layout.
inline uint32_t ntpInterval(bool dated, uint32_t stock) {
  return ntpPollSeconds(grouped(), dated, stock);
}

inline const char* configuration() {
  return settings().text;
}

inline uint32_t cooldown() {
  const uint32_t last = settings().requestedAt.load();
  const uint32_t age = uptimeSeconds() - last;
  return last && age < 60 ? 60 - age : 0;
}

// Report a step only after its actual deserializeState call. A mismatch
// with the requested UTC position can occur while reading a slow page.
inline void writeTracking(JsonObject root) {
  const Config& cfg = settings();
  if (!cfg.includes(currentPlaylist)) return;
  JsonObject track = root.createNestedObject(F("mcoTrack"));
  track["v"] = 1;
  track["n"] = responses().load();
  track["wait"] = cooldown();
  JsonArray hold = track.createNestedArray("hold");
  const auto left = cfg.hold.remaining();
  hold.add(cfg.hold.version.load());
  hold.add(left);
  hold.add(left ? cfg.plan.pages[cfg.hold.target.page].slot : 0);
  hold.add(left ? cfg.hold.target.tick : 0);
  JsonArray frame = track.createNestedArray("frame");
  const uint32_t painted = cfg.painted.load();
  if (painted && static_cast<int>(painted >> 16) == currentPlaylist &&
      (painted & 255) == static_cast<unsigned>(currentPreset) &&
      bri && !realtimeMode && !nightlightActive && !doAdvancePlaylist) {
    frame.add(painted >> 16);
    frame.add((painted >> 8) & 255);
    frame.add(painted & 255);
  }
}

// Called under the server JSON lock (54ad04bd wled_server.cpp:422–459).
// Commands bind to this controller's exact installed and running timeline.
// Never accept arbitrary preset data, time values or a server address.
inline bool matches(JsonObject root, JsonObject request) {
  const Config& cfg = settings();
  return root.size() == 1 && request["n"].is<uint32_t>() &&
      request["n"].as<uint32_t>() == responses().load() &&
      request["mac"] == escapedMac.c_str() && request["plan"] == cfg.text &&
      cfg.includes(currentPlaylist) && synced() && ntpConnected && bri &&
      !realtimeMode && !nightlightActive && !doAdvancePlaylist && !doReboot;
}

inline bool requestHold(JsonObject root) {
  JsonObject request = root["mcoHold"];
  Config& cfg = settings();
  Hold& hold = cfg.hold;
  const uint32_t painted = cfg.painted.load();
  if (!matches(root, request) || request.size() != 6 ||
      !request["revision"].is<uint32_t>() || request["revision"].as<uint32_t>() != hold.version.load() ||
      !request["slot"].is<uint8_t>() || !request["tick"].is<uint32_t>() ||
      !painted || static_cast<int>(painted >> 16) != currentPlaylist ||
      (painted & 255) != static_cast<unsigned>(currentPreset)) return false;
  const int slot = request["slot"];
  const uint32_t tick = request["tick"];
  if (!slot) {
    if (tick || !hold.remaining()) return false;
    hold.release();
    return true;
  }
  const int page = cfg.plan.index(slot);
  if (page < 0 || tick >= cfg.plan.pages[page].ticks) return false;
  hold.target = {static_cast<uint8_t>(page), tick};
  hold.since.store(uptimeSeconds());
  hold.version.fetch_add(1);
  hold.changed.store(true);
  return true;
}

inline bool requestRefresh(JsonObject root) {
  Config& cfg = settings();
  JsonObject request = root["mcoRefresh"];
  if (!matches(root, request) || request.size() != 3 ||
      cooldown() || cfg.pending.load()) return false;
  cfg.requestedAt.store(uptimeSeconds());
  cfg.pending.store(true);
  return true;
}

// Called with the JSON lock in both the disk and request paths
// (54ad04bd cfg.cpp:811-820,853-889,1342-1344, wled_server.cpp:457-475).
inline void configure(JsonObject doc) {
  if (!doc["mcoFrame"].is<const char*>()) return;
  const char* raw = doc["mcoFrame"];
  Plan next{};
  if (!next.parse(raw)) return;
  Config& cfg = settings();
  uint32_t mask[8]{};
  for (unsigned i = 0; i < next.count; ++i) {
    const uint8_t slot = next.pages[i].slot;
    mask[slot >> 5] |= 1U << (slot & 31);
  }
  cfg.hold.release();
  cfg.plan = next;
  cfg.painted.store(0);
  cfg.pending.store(false);
  std::memcpy(cfg.text, raw, std::strlen(raw) + 1);
  ++cfg.generation;
  for (unsigned i = 0; i < 8; ++i) cfg.occupied[i].store(mask[i]);
}

} // namespace mco_frame
