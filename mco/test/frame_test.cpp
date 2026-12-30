// SPDX-License-Identifier: EUPL-1.2
// mco-test: -Iwled00
#include "mco_frame_plan.h"
#include <cassert>
#include <cstdio>
#include <string>

struct Entry {
  uint8_t preset;
  uint16_t tr;
  uint32_t dur;
};

using namespace mco_frame;
static const Entry first[] = {{17, 0, 100}, {18, 0, 300}, {19, 0, 200}};
static const Entry second[] = {{23, 0, 200}, {22, 0, 400}};
static const char* linked = "1:8,6,4f44a955:7,6,442ac782";

static void checkPlan() {
  Plan plan{};
  assert(plan.parse("") && plan.count == 0);
  for (const char* bad : {
      "1", "2:8,6,4f44a955", "1:0,6,4f44a955", "1:08,6,4f44a955",
      "1:251,6,4f44a955", "1:8,0,4f44a955", "1:8,4294967001,4f44a955",
      "1:8,999999999999999999,4f44a955", "1:8,-6,4f44a955",
      "1:8,6,4f44a95", "1:8,6,4f44a9550", "1:8,6,4F44a955",
      "1:8,6,4f44a955 ", "1:8,6,4f44a955:", "1:8,6,4f44a955:8,2,00000000"}) {
    assert(!plan.parse(bad));
  }
  assert(plan.parse(linked));
  assert(plan.count == 2 && plan.ticks == 12);
  assert(plan.index(8) == 0 && plan.index(7) == 1);
  assert(plan.index(-1) == -1 && plan.index(250) == -1);
  assert(plan.valid(0, first, 3, 2, 7, 0));
  // WLED increments repeat on load and decrements it at the first step.
  assert(plan.valid(1, second, 2, 1, 8, 0));
  assert(!plan.valid(0, first, 3, 0, 7, 0));
  assert(!plan.valid(0, first, 3, 2, 8, 0));
  assert(!plan.valid(0, first, 3, 2, 7, 1));
  assert(!plan.valid(0, first, 2, 2, 7, 0));
  Entry changed[] = {first[0], first[1], first[2]};
  changed[1].tr = 1;
  assert(!plan.valid(0, changed, 3, 2, 7, 0));
  changed[1] = {21, 0, 300};
  assert(!plan.valid(0, changed, 3, 2, 7, 0));
  changed[1] = {18, 0, 301};
  assert(!plan.valid(0, changed, 3, 2, 7, 0));
  assert(plan.parse("1:8,6,4f44a955"));
  assert(plan.valid(0, first, 3, 0, 0, 0));
  assert(!plan.valid(0, first, 3, 1, 0, 0));
  assert(!plan.valid(0, first, 3, 0, 8, 0));
}

static void checkTime() {
  Plan plan{};
  assert(plan.parse(linked));
  const uint64_t epochMs = 1800000000000ULL;
  // Epoch ticks are unbounded by either board's uptime or a 32-bit millis wrap.
  auto frame = [&](uint64_t unixMs) {
    const Position pos = plan.position(unixMs / 100);
    if (pos.page == 0) return first[stepAt(first, 3, pos.tick)].preset;
    return second[stepAt(second, 2, pos.tick)].preset;
  };
  assert(frame(epochMs) == 17 && frame(epochMs + 99) == 17);
  assert(frame(epochMs + 100) == 18 && frame(epochMs + 399) == 18);
  assert(frame(epochMs + 400) == 19 && frame(epochMs + 599) == 19);
  assert(frame(epochMs + 600) == 23 && frame(epochMs + 799) == 23);
  assert(frame(epochMs + 800) == 22 && frame(epochMs + 1199) == 22);
  assert(frame(epochMs + 1200) == 17);
  // A board joining after a missed boundary skips straight to the new page.
  Plan reboot{};
  assert(reboot.parse(linked));
  const uint64_t late = epochMs + 86400000ULL * 500 + 988;
  assert(reboot.position(late / 100).page == 1 && frame(late) == 22);
  assert(frame(late - 33) == frame(late + 10));
  // Clock uncertainty matters across a boundary. There is no physical latch.
  assert(frame(epochMs + 599) != frame(epochMs + 600));
  assert(!eligible(false, true, false, false, false, false));
  assert(!eligible(true, false, false, false, false, false));
  assert(!eligible(true, true, true, false, false, false));
  assert(!eligible(true, true, false, true, false, false));
  assert(!eligible(true, true, false, false, true, false));
  assert(!eligible(true, true, false, false, false, true));
  assert(eligible(true, true, false, false, false, false));
}

static void checkLongLoop() {
  std::string recipe = "1";
  for (int i = 0; i < 40; ++i) {
    recipe += ":" + std::to_string(200 - i) + ",100,003e37dd";
  }
  recipe += ":160,96,e8077e65";
  Plan plan{};
  assert(plan.parse(recipe.c_str()));
  assert(plan.count == 41 && plan.ticks == 4096);
  assert(!plan.parse((recipe + ":159,1,61934b46").c_str()));
  assert(plan.parse(recipe.c_str()));
  Entry steps[100];
  for (Entry& step : steps) step = {23, 0, 100};
  assert(plan.valid(0, steps, 100, 2, 199, 0));
  assert(!plan.valid(0, steps, 101, 2, 199, 0));
  for (Entry& step : steps) step = {24, 0, 100};
  assert(plan.valid(40, steps, 96, 1, 200, 0));
  assert(plan.position(4095).page == 40);
  assert(plan.position(4095).tick == 95);
  assert(plan.position(4096).page == 0);
  assert(plan.position(4096).tick == 0);
  assert(plan.parse("1:20,4294967000,f35d037d:21,4294967000,f35d037d"));
  for (Entry& step : steps) step = {1, 0, 4294967000U};
  assert(plan.valid(0, steps, 100, 2, 21, 0));
  assert(plan.ticks == 8589934000ULL);
  assert(plan.position(8589933999ULL).page == 1);
  assert(stepAt(steps, 100, plan.position(8589933999ULL).tick) == 99);
}

// Stock WLED asks for the time every 42,000 s (ntp.cpp NTP_SYNC_INTERVAL).
// A frame group or a dated start needs a fresher clock, but a failed lookup
// pauses by (interval - 300 s), so no interval may be 300 s or less.
constexpr uint32_t stockNtp = 42000;

static void ntp_interval_stock_without_group() {
  assert(ntpPollSeconds(false, false, stockNtp) == 42000);
}

static void ntp_interval_with_group() {
  assert(ntpPollSeconds(true, false, stockNtp) == 600);
  assert(ntpPollSeconds(true, true, stockNtp) == 600);
}

static void ntp_interval_with_one_time_date() {
  assert(ntpPollSeconds(false, true, stockNtp) == 600);
}

static void ntp_interval_always_above_retry_pause() {
  for (bool grouped : {false, true})
    for (bool dated : {false, true})
      assert(ntpPollSeconds(grouped, dated, stockNtp) > 300);
}

int main() {
  ntp_interval_stock_without_group();
  ntp_interval_with_group();
  ntp_interval_with_one_time_date();
  ntp_interval_always_above_retry_pause();
  checkPlan();
  checkTime();
  checkLongLoop();
  puts("Frame plan checks passed");
}
