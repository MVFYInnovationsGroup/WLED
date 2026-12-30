// SPDX-License-Identifier: EUPL-1.2
// Virtual controller for the interop test of the app's client, which drives
// it from the other side. stdin carries the unmodified HTTP stream. stdout
// requests a poll or supplies the POST body.
#include <chrono>
#include <cstdio>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>
#include "Lighting.h"

using namespace mco_power;

static bool receive(Response& response) {
  char ch;
  while (!response.complete()) {
    if (!std::cin.get(ch) || !response.feed(&ch, 1)) return false;
  }
  return true;
}

// Only committed bytes and the simulated board's boot settings survive a
// restart. Use the same serializer and storage reads as the ESP32.
struct Flash final : TimerStorage {
  std::vector<uint8_t> bytes;
  bool load(void* data, size_t capacity, size_t& size) override {
    if (bytes.size() > capacity) return false;
    size = bytes.size();
    if (size) memcpy(data, bytes.data(), size);
    return true;
  }
  bool save(const void* data, size_t size) override {
    const auto* first = static_cast<const uint8_t*>(data);
    bytes.clear();
    if (size) bytes.assign(first, first + size);
    return true;
  }
};

int main() {
  Gate gate;
  TimedPower timed;
  bool power = false;
  Flash flash;
  const uint8_t binding[16]{1};
  auto lighting = std::make_unique<LightBank>();
  if (!lighting->begin(&flash, binding) || !lighting->persistent()) return 5;
  unsigned restored = 0;
  State live{};
  live.count = 60;
  live.level = 88;
  live.channels = 7;
  State section = live;
  section.zone = Zone{3, 60, 20};
  section.count = section.zone.length;
  section.reversed = true;
  auto read = [&](const Zone& zone, State& value) {
    if (zone.present() && !zone.same(section.zone)) return false;
    value = zone.present() ? section : live;
    value.master = live.master;
    return true;
  };
  auto write = [&](const Zone& zone, Action action, const Options& options) {
    State& target = zone.present() ? section : live;
    if (action == Action::Level) (zone.present() ? section.level : live.master) = options.level;
    else if (action == Action::Start || action == Action::End) {
      if (!zone.present()) return false;
      section.on = action == Action::Start;
    }
    else if (action == Action::Look) {
      if (options.motion != 9 || options.speed != 71 || options.intensity != 255 ||
          options.colors[1] != 0xffaa0000 || options.colors[2]) return false;
      memcpy(target.colors, options.colors, sizeof(target.colors));
      target.level = options.level;
      target.temperature = options.temperature;
    } else return false;
    return true;
  };
  for (Action expected : {Action::Check, Action::On,
      Action::View, Action::Level, Action::View, Action::Look,
      Action::View, Action::End, Action::View, Action::Cancel,
      Action::View, Action::Level, Action::View, Action::End,
      Action::View, Action::Start, Action::View, Action::Look,
      Action::View, Action::End, Action::View, Action::Cancel,
      Action::Check, Action::Off, Action::Clock, Action::OnAt}) {
    std::cout << "poll" << std::endl;
    Response poll;
    Command command{};
    if (!receive(poll) || !parse(poll.body(), poll.size(), command) ||
        command.action != expected) return 1;

    using namespace std::chrono;
    auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch());
    Text out{};
    if (command.action == Action::Clock) {
      if (power || !timed.review(gate, command, now.count(), true, power)) return 9;
      snprintf(out, sizeof(out), "CLOCK OFF %llu", (unsigned long long)now.count());
    } else if (command.lighting()) {
      if (!power || !gate.accept(command, now.count()) ||
          !lighting->execute(command, now.count(), out, write, read)) return 4;
    } else {
      if (command.timed()) {
        const auto start = steady_clock::now();
        if (!timed.arm(gate, command, now.count(), 0, true, power)) return 10;
        while (timed.waiting()) {
          const auto elapsed = duration_cast<milliseconds>(steady_clock::now() - start);
          now = duration_cast<milliseconds>(system_clock::now().time_since_epoch());
          const auto step = timed.poll(now.count(), elapsed.count(), true, power, command);
          if (step == TimedPower::Step::Refused) return 11;
          if (step == TimedPower::Step::Waiting) std::this_thread::sleep_for(milliseconds(2));
        }
      }
      Result result = lighting->power(gate, command, now.count(), true,
          [&] { return power; }, [&](bool on) { power = on; live.master = on ? 151 : 0; });
      if (command.at && result == Result::On)
        snprintf(out, sizeof(out), "RAN ON %llu", (unsigned long long)command.at);
      else strcpy(out, result == Result::On ? "ON" : result == Result::Off ? "OFF" : "BUSY");
    }
    std::cout << command.id << ' ' << out << std::endl;
    Response reply;
    if (!receive(reply) || strcmp(reply.body(), "OK")) return 2;
    if (command.keep || command.action == Action::Cancel) {
      // Rebuild the volatile timer bank after a confirmed save and again
      // after cancellation. Use a fresh trusted clock with unchanged lights.
      lighting = std::make_unique<LightBank>();
      if (!lighting->begin(&flash, binding)) return 6;
      gate = Gate{};
      now = duration_cast<milliseconds>(system_clock::now().time_since_epoch());
      lighting->tick(now.count(), true, write, read);
      if (lighting->waiting() != command.keep) return 7;
      if (command.keep) ++restored;
    }
  }
  if (restored != 2) return 8;
  std::cout << "done" << std::endl;
  return std::cin.get() == EOF ? 0 : 3;
}
