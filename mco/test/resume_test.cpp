// SPDX-License-Identifier: EUPL-1.2
// mco-test: staged
// Host-only checks using a temporary copy of the pinned Timer declaration.
#include "ArduinoJson-v6.h"
#include <cassert>
#include <cstdio>
#include <vector>
#define TH_SUNRISE 255
#define TH_SUNSET 254
#include "timer_layout.h"
#include "mco_resume.h"

using namespace mco_resume;
constexpr uint32_t utc = 31000000;
constexpr int rise = 7 * 60, set = 17 * 60 + 35;
constexpr uint8_t scene = 4, off = 7, game = 9;

// Thursday, December 24, 2026.
Local at(int hour, int minute = 0) { return {hour * 60 + minute, 4, 2026, 12, 24}; }
uint8_t last(const std::vector<Timer>& rows, const Local& now) {
  return lastAction(rows, now, utc, rise, set);
}

int main() {
  // Sunset to 11 PM, every day.
  const Timer on(scene, TH_SUNSET, -15, 255), stop(off, 23, 0, 255);
  const std::vector<Timer> nightly{on, stop};
  assert(last(nightly, at(19)) == scene);       // Power returns in the evening.
  assert(last(nightly, at(17, 20)) == scene);   // The very minute it starts.
  assert(last(nightly, at(17, 19)) == off);     // Not yet. Last night ended.
  assert(last(nightly, at(3)) == off);          // Overnight stays off.
  assert(last(nightly, at(12)) == off);         // Noon stays off.
  assert(last(nightly, at(23)) == off);
  assert(last({stop, on}, at(19)) == scene);    // Row order is irrelevant.
  assert(!last({}, at(19)));

  // Past midnight: the shutoff the outage swallowed still counts.
  const std::vector<Timer> late{Timer(scene, 18, 0, 255), Timer(off, 1, 30, 255)};
  assert(last(late, at(1)) == scene && last(late, at(1, 30)) == off);
  assert(last(late, at(2)) == off);

  // Wednesdays only (bit 3). Thursday 1 AM belongs to Wednesday's run.
  const Timer wednesday(scene, 18, 0, 1 | 1 << 3);
  assert(last({wednesday}, at(1)) == scene && !last({wednesday}, at(18, 1)));
  assert(!last({Timer(scene, 18, 0, 1 | 1 << 4)}, at(17)));
  // Nothing older than a day, disabled, unset or out of range.
  assert(!last({Timer(scene, 18, 0, 1 | 1 << 2)}, at(19)));
  assert(!last({Timer(scene, 18, 0, 254)}, at(19)));
  assert(!last({Timer(0, 18, 0, 255), Timer(251, 18, 0, 255)}, at(19)));

  // A season ending last night, one across New Year and month boundaries.
  const Timer season(scene, 18, 0, 255, 12, 12, 1, 23);
  assert(last({season}, at(1)) == scene && !last({season}, at(18, 1)));
  const Timer winter(scene, 18, 0, 255, 12, 1, 31, 2);
  assert(last({winter}, {60, 5, 2027, 1, 1}) == scene);
  assert(!last({winter}, {19 * 60, 7, 2027, 1, 3}));
  Local march = yesterday({60, 1, 2028, 3, 1});
  assert(march.month == 2 && march.date == 29 && march.weekday == 7);
  assert(yesterday({0, 2, 2027, 3, 1}).date == 28);
  Local newYear = yesterday({0, 5, 2027, 1, 1});
  assert(newYear.year == 2026 && newYear.month == 12 && newYear.date == 31);

  // Hourly rows, solar times across midnight and a missing solar event.
  const Timer hourly(scene, 24, 30, 255);
  assert(last({hourly, stop}, at(12, 45)) == scene);
  assert(timeOf(hourly, rise, set, 10) == 23 * 60 + 30);
  assert(timeOf(hourly, rise, set, 12 * 60 + 10) == 11 * 60 + 30);
  assert(timeOf(Timer(1, TH_SUNRISE, -30, 255), 10, set, 0) == day - 20);
  assert(!lastAction({on}, at(19), utc, rise, -1));

  // The last row wins a shared minute, exactly like a live timer.
  assert(last({Timer(1, 18, 0, 255), Timer(2, 18, 0, 255)}, at(19)) == 2);

  // A newer one-time event decides for itself. An older one is history.
  Timer dated(game, 18, 30, 0);
  dated.mcoOnce = utc - 30;
  assert(!last({on, stop, dated}, at(19)) && !last({dated, on, stop}, at(19)));
  dated.mcoOnce = utc - 300;
  assert(last({on, stop, dated}, at(19)) == scene);
  dated.mcoOnce = utc + 30;
  assert(last({on, stop, dated}, at(19)) == scene);

  // Opted-in startup only, once, and only while nobody touched the lights.
  Startup stock, preset, dark, touched, busy;
  stock.observe(true, 0, 128);
  preset.observe(false, 3, 0);
  assert(!stock.waiting() && !stock.decide(true) && !preset.decide(true));
  dark.observe(false, 0, 0);
  dark.observe(true, 0, 0);  // A later settings change is not a restart.
  assert(dark.waiting() && dark.decide(true) && !dark.decide(true));
  assert(dark.waiting());    // A later timer may still need to wake it.
  dark.observe(false, 0, 90);
  dark.observe(false, 0, 0);
  assert(!dark.waiting());   // Turned on, then off by hand: leave it off.
  touched.observe(false, 0, 0);
  touched.observe(false, 0, 128);
  assert(!touched.decide(true));
  busy.observe(false, 0, 0);
  assert(!busy.decide(false) && !busy.decide(true));

  // Garage only on a three-section board: the others must stay dark.
  StaticJsonDocument<512> doc;
  JsonObject look = doc.to<JsonObject>();
  look["n"] = "M2/garage";
  JsonObject garage = look.createNestedArray("seg").createNestedObject();
  garage["id"] = 1;
  garage["on"] = true;
  garage["bri"] = 200;
  std::vector<size_t> darkened;
  const auto turnOff = [&](size_t i) { darkened.push_back(i); };
  assert(wakePart(look, 3, turnOff) && (darkened == std::vector<size_t>{0, 2}));
  darkened.clear();
  assert(!wakePart(look, 1, turnOff) && darkened.empty());
  garage["on"] = false;
  assert(!wakePart(look, 3, turnOff) && darkened.empty());
  garage["on"] = true;
  look["n"] = "Party";
  assert(!wakePart(look, 3, turnOff) && darkened.empty());
  look["n"] = "M2/garage";
  look["on"] = true;
  assert(!wakePart(look, 3, turnOff) && darkened.empty());
  std::puts("Schedule recovery after an outage checks passed");
}
