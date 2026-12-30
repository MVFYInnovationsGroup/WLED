// SPDX-License-Identifier: EUPL-1.2
#pragma once

// Optional additions to Timer in 54ad04bd fcn_declare.h:240-256. Keep the
// normal weekday and enable bits zero, even when writing back to flash
// (cfg.cpp:744-775,1300-1316). A stock image sees only a disabled row.
namespace mco_dates {
constexpr uint32_t first = 28401120u;  // 2024-01-01 UTC in minutes
constexpr uint32_t limit = 68374080u;  // 2100-01-01 UTC

// Private tag only between applyPreset and handlePresets, then NO_NOTIFY
// (54ad04bd const.h:301-313, presets.cpp:127-132,155-199). A segment "on"
// cannot lift master Off (json.cpp:378-397). Only wake a complete board
// when every section has an explicit command and at least one is lit.
constexpr uint8_t callMode = 253;
inline bool canWake(JsonObject preset, size_t count) {
  const char* name = preset["n"];
  JsonArray commands = preset["seg"];
  if (!name || strncmp(name, "M2/", 3) || !count || commands.size() != count ||
      preset.containsKey("on") || preset.containsKey("bri")) return false;
  bool lit = false;
  for (size_t i = 0; i < count; i++) {
    bool found = false;
    for (JsonObject command : commands) {
      if (!command["id"].is<uint8_t>() || command["id"].as<uint8_t>() != i) continue;
      if (!command["on"].is<bool>() || command.containsKey("start") ||
          command.containsKey("stop")) return false;
      found = true;
      if (command["on"].as<bool>() && command["bri"].as<uint8_t>()) lit = true;
    }
    if (!found) return false;
  }
  return lit;
}

inline void read(JsonObject row, Timer& t) {
  const JsonVariant start = row["mcoOnce"];
  const JsonVariant end = row["mcoUntil"];
  if (!start.is<uint32_t>() || t.weekdays || !t.preset || t.preset > 250 ||
      t.hour > 23 || t.minute < 0 || t.minute > 59) return;
  const auto at = start.as<uint32_t>();
  if (at < first || at >= limit) return;
  if (row.containsKey("mcoUntil")) {
    if (!end.is<uint32_t>()) return;
    const auto until = end.as<uint32_t>();
    if (until <= at || until >= limit || until - at > 25 * 60) return;
    t.mcoUntil = until;
  }
  t.mcoOnce = at;
}

// True while any row carries a one-time date (set only by read() above).
inline bool any(const std::vector<Timer>& rows) {
  for (const Timer& row : rows) {
    if (row.mcoOnce) return true;
  }
  return false;
}

inline void write(JsonObject row, const Timer& t) {
  if (t.mcoOnce) row["mcoOnce"] = t.mcoOnce;
  if (t.mcoUntil) row["mcoUntil"] = t.mcoUntil;
}

// Called from the one-second tick with a recent NTP sample only (pinned
// ntp.cpp:178-192,310-326). UTC avoids ambiguous clock changes. Never replay
// missed starts on a later NTP refresh or on a backwards clock correction.
class Clock {
  uint32_t last = 0;
public:
  uint8_t tick(const std::vector<Timer>& rows, uint32_t minute,
               uint32_t uptimeSeconds, bool idle) {
    if (minute < first || minute >= limit || minute <= last) return 0;
    const bool startup = !last && uptimeSeconds < 300 && idle;
    last = minute;
    uint8_t due = 0, resume = 0;
    bool ambiguous = false;
    for (const Timer& row : rows) {
      if (!row.mcoOnce || row.weekdays || !row.preset || row.preset > 250) continue;
      if (row.mcoOnce == minute) {
        if (due) return 0;  // only one preset can queue (presets.cpp:127-132)
        due = row.preset;
      } else if (startup && row.mcoOnce < minute && minute < row.mcoUntil) {
        // Recover only an explicitly approved interval with its return
        // still present. Never replay a finished interval or an orphan.
        for (const Timer& end : rows) {
          if (end.mcoOnce == row.mcoUntil && !end.mcoUntil && !end.weekdays &&
              end.preset && end.preset <= 250) {
            if (resume) ambiguous = true;
            resume = row.preset;
          }
        }
      }
    }
    return due ? due : ambiguous ? 0 : resume;
  }
};
} // namespace mco_dates
