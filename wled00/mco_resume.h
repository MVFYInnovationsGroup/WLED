// SPDX-License-Identifier: EUPL-1.2
#pragma once

// After an outage, do what the schedule last asked for. Opt in with WLED's
// own startup settings: lights off at power-up and no startup preset
// (54ad04bd wled.cpp:686-702, cfg.cpp:599-600). The board then boots dark
// in place of the orange default and this decides once, on the first
// trusted network time. Any change to the lights before then wins.
namespace mco_resume {
constexpr int day = 24 * 60;

struct Local {
  int minute;     // Minutes past local midnight.
  int weekday;    // 1 = Monday, as in Timer::weekdays.
  int year, month, date;
};

inline int monthDays(int year, int month) {
  if (month == 2) return (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)) ? 29 : 28;
  return month == 4 || month == 6 || month == 9 || month == 11 ? 30 : 31;
}

inline Local yesterday(Local at) {
  at.weekday = at.weekday == 1 ? 7 : at.weekday - 1;
  if (--at.date < 1) {
    if (--at.month < 1) { at.month = 12; --at.year; }
    at.date = monthDays(at.year, at.month);
  }
  return at;
}

// Same rules as isTodayInDateRange (ntp.cpp:398-427) for another date.
inline bool inSeason(const Timer& t, const Local& at) {
  if (!t.monthStart || !t.dayStart) return true;
  const int from = t.monthStart * 32 + t.dayStart;
  const int until = (t.monthEnd ? t.monthEnd : t.monthStart) * 32 + (t.dayEnd ? t.dayEnd : 31);
  const int today = at.month * 32 + at.date;
  return from <= until ? today >= from && today <= until : today >= from || today <= until;
}

// Minutes past midnight, or -1 when this row has no such time. Solar rows
// use today's event for yesterday too, a difference of about two minutes.
inline int timeOf(const Timer& t, int sunrise, int sunset, int clock) {
  if (t.isSunrise() || t.isSunset()) {
    const int event = t.isSunrise() ? sunrise : sunset;
    return event < 0 ? -1 : ((event + t.minute) % day + day) % day;
  }
  if (t.minute < 0 || t.minute > 59 || t.hour > 24) return -1;
  if (t.hour < 24) return t.hour * 60 + t.minute;
  const int hourly = clock - clock % 60 + t.minute;  // Every hour.
  return hourly <= clock ? hourly : hourly < 60 ? day - 60 + t.minute : hourly - 60;
}

// The most recent recurring action in the last 24 hours, or zero. The last
// row wins a shared minute, as in checkTimers (ntp.cpp:429-469). A newer
// one-time event has its own approval to restart (mco_dates.h), so an older
// nightly look must not light up over it.
inline uint8_t lastAction(const std::vector<Timer>& rows, const Local& now,
                          uint32_t utcMinute, int sunrise, int sunset) {
  const Local before = yesterday(now);
  int best = day;
  uint8_t slot = 0;
  for (const Timer& t : rows) {
    if (t.mcoOnce) {
      if (t.mcoOnce > utcMinute || utcMinute - t.mcoOnce >= uint32_t(best)) continue;
      best = utcMinute - t.mcoOnce;
      slot = 0;
      continue;
    }
    if (!t.isEnabled() || t.preset > 250) continue;
    const int at = timeOf(t, sunrise, sunset, now.minute);
    if (at < 0) continue;
    for (int back = 0; back < 2; back++) {
      const Local& on = back ? before : now;
      const int age = now.minute - at + back * day;
      if (age < 0 || !((t.weekdays >> on.weekday) & 1) || !inSeason(t, on)) continue;
      if (age < best || (age == best && slot)) { best = age; slot = t.preset; }
      break;
    }
  }
  return slot;
}

// True from an opted-in startup until anything turns the lights on.
class Startup {
  bool started = false, dark = false, decided = false;
public:
  void observe(bool turnOnAtBoot, uint8_t bootPreset, uint8_t brightness) {
    if (!started) { started = true; dark = !turnOnAtBoot && !bootPreset; }
    if (brightness) dark = false;
  }
  bool waiting() const { return dark; }
  bool decide(bool idle) {
    if (decided) return false;
    decided = true;
    return dark && idle;
  }
};

inline Startup& startup() {
  static Startup state;
  return state;
}

// A look for part of a board carries no master power, so it would stay
// dark after this startup. Wake the board for it and keep the sections it
// does not name off, or they would show the orange startup color. Managed
// presets only. A complete board already has its own rule (mco_dates.h).
template <typename TurnOff>
inline bool wakePart(JsonObject preset, size_t count, TurnOff turnOff) {
  const char* name = preset["n"];
  JsonArray commands = preset["seg"];
  if (!name || strncmp(name, "M2/", 3) || !count || !commands.size() ||
      preset.containsKey("on") || preset.containsKey("bri")) return false;
  bool lit = false;
  for (JsonObject command : commands) {
    if (!command["id"].is<uint8_t>() || command["id"].as<uint8_t>() >= count ||
        !command["on"].is<bool>() || command.containsKey("start") ||
        command.containsKey("stop")) return false;
    if (command["on"].as<bool>() && command["bri"].as<uint8_t>()) lit = true;
  }
  if (!lit) return false;
  for (size_t i = 0; i < count; i++) {
    bool named = false;
    for (JsonObject command : commands) named |= command["id"].as<uint8_t>() == i;
    if (!named) turnOff(i);
  }
  return true;
}
} // namespace mco_resume
