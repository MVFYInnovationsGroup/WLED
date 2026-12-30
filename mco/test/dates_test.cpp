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
#include "mco_dates.h"

using mco_dates::Clock;
constexpr uint32_t kickoff = 31000000, finish = kickoff + 180;

Timer event(uint8_t slot, uint32_t minute, uint32_t until = 0) {
  Timer t(slot, 18, 30, 0);
  StaticJsonDocument<256> doc;
  JsonObject row = doc.to<JsonObject>();
  row["mcoOnce"] = minute;
  if (until) row["mcoUntil"] = until;
  mco_dates::read(row, t);
  assert(!t.isEnabled());
  return t;
}

int main() {
  StaticJsonDocument<1024> look;
  JsonObject preset = look.to<JsonObject>();
  preset["n"] = "M2/dated";
  JsonArray commands = preset.createNestedArray("seg");
  JsonObject a = commands.createNestedObject();
  a["id"] = 0;
  a["on"] = true;
  a["bri"] = 100;
  assert(!mco_dates::canWake(preset, 2));
  assert(mco_dates::canWake(preset, 1));
  JsonObject b = commands.createNestedObject();
  b["id"] = 0;
  b["on"] = false;
  assert(!mco_dates::canWake(preset, 2));
  b["id"] = 1;
  assert(mco_dates::canWake(preset, 2));
  a["on"] = false;
  assert(!mco_dates::canWake(preset, 2));
  auto start = event(4, kickoff, finish), end = event(7, finish);
  std::vector<Timer> rows{start, end};
  StaticJsonDocument<256> doc;
  mco_dates::write(doc.to<JsonObject>(), start);
  assert(doc["mcoOnce"] == kickoff && doc["mcoUntil"] == finish);
  Timer copy(4, 18, 30, 0);
  mco_dates::read(doc.as<JsonObject>(), copy);
  assert(copy.mcoOnce == kickoff && copy.mcoUntil == finish && !copy.isEnabled());
  assert(!event(2, 0).mcoOnce && !event(251, kickoff).mcoOnce);
  assert(!event(2, kickoff, kickoff).mcoOnce);
  assert(!event(2, kickoff, kickoff + 1501).mcoOnce);
  doc["mcoOnce"] = "31000000";
  Timer bad(3, 18, 30, 0);
  mco_dates::read(doc.as<JsonObject>(), bad);
  assert(!bad.mcoOnce);
  Clock running;
  assert(!running.tick(rows, 0, 0, true));
  assert(!running.tick(rows, kickoff - 1, 10, true));
  assert(running.tick(rows, kickoff, 15000, true) == 4);
  assert(!running.tick(rows, kickoff, 15100, true));
  assert(!running.tick(rows, kickoff + 5, 25000, true));
  assert(!running.tick(rows, kickoff, 50000, true));
  assert(running.tick(rows, finish, 100000, true) == 7);
  assert(!running.tick(rows, kickoff + 365 * 1440, 1, true));
  Clock restarted;
  assert(restarted.tick(rows, kickoff + 2, 55, true) == 4);
  assert(!restarted.tick(rows, kickoff + 3, 85000, true));
  assert(restarted.tick(rows, finish, 300000, true) == 7);
  assert(!Clock().tick(rows, finish + 1, 100, true));
  assert(!Clock().tick(rows, kickoff + 2, 300, true));
  assert(Clock().tick(rows, kickoff + 2, 299, true) == 4);
  assert(!Clock().tick(rows, kickoff + 2, 100, false));
  assert(!Clock().tick({start}, kickoff + 2, 100, true));
  assert(!Clock().tick({event(2, kickoff), end}, kickoff + 2, 100, true));
  assert(!Clock().tick({start, start, end}, kickoff, 10, true));
  assert(!Clock().tick({start, start, end}, kickoff + 1, 10, true));
  // The NTP interval stays fast only while a one-time date exists.
  assert(!mco_dates::any({}));
  assert(!mco_dates::any({event(2, 0), event(251, kickoff)}));
  assert(mco_dates::any({start}) && mco_dates::any({Timer(1, 8, 0, 0), end}));
  std::puts("Exact dates and restart checks passed");
}
