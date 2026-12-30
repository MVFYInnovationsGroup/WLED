// SPDX-License-Identifier: EUPL-1.2
// McoPower's zones, their lighting and the timers it keeps (Lighting.h).
// Built and run by mco/test.sh.
#include <cassert>
#include <string>
#include "Lighting.h"

using namespace mco_power;

static void zoneTests() {
  struct OrderMap {
    struct Override { uint16_t start, len; };
    Override entries[2]{{0,60},{90,12}};
    unsigned count() const { return 2; }
    const Override* get(unsigned i) const { return &entries[i]; }
  } order;
  assert(fixedOrder(order, 60, 90));
  assert(!fixedOrder(order, 59, 90) && !fixedOrder(order, 60, 91));
  order.entries[0] = {65534, 2};
  assert(!fixedOrder(order, 65534, 65535));
  const std::string id = "1234567890abcdef0123456789abcdef";
  const std::string expiry = " 1781234567899";
  const std::string proof = " " + id + expiry;
  Command command{};
  auto decode = [&](const std::string& body, bool view = false) {
    const auto raw = id + " " + body + (view ? expiry : proof);
    return parse(raw.data(), raw.size(), command);
  };
  assert(decode("Z0:0:1 VIEW", true) && command.zone.present());
  assert(decode("Z255:65534:1 VIEW", true));
  assert(command.zone.id == 255 && command.zone.stop() == 65535);
  assert(decode("Z255:0:65535 END 0") && command.action == Action::End && !command.options.minutes);
  assert(decode("Z2:60:30 START") && command.action == Action::Start);
  assert(command.zone.overlaps(61, 62) && command.zone.overlaps(0, 61));
  assert(!command.zone.overlaps(60, 60) && !command.zone.overlaps(0, 60));
  assert(!command.zone.overlaps(90, 92) && command.zone.overlaps(89, 91));
  for (const auto* bad : {"Z:60:30", "Z2::30", "Z2:60:", "Z02:60:30", "Z2:060:30",
      "Z2:60:030", "Z2:60:30:1", "Z2:65534:2", "z2:60:30", "Z2:65535:1", "Z256:0:1",
      "Z2:-1:30", "Z-2:60:30", "Z2:60:0", "Z2:60:+30", "Z2:0:65536", "Z2 60 30",
      "Z2:60:30 Z3:90:30", "Z2:60:30 "}) {
    assert(!decode(std::string(bad) + " VIEW", true));
  }
  for (const auto* bad : {"Z2:60:30 CHECK", "Z2:60:30 ON", "Z2:60:30 OFF",
                         "Z2:60:30 START", "Z2:60:30 CANCEL", "Z2:60:30 END 0"})
    assert(!decode(bad, true));
  for (const auto* bad : {"START", "END 0", "Z2:60:30 START 0", "Z2:60:30 END",
      "Z2:60:30 LEVEL 1 0", "Z2:60:30 CANCEL 1", "Z2:60:30 END 1441", "Z2:60:30 VIEW"})
    assert(!decode(bad));
  const std::string longest =
      "Z255:10000:55535 LOOK 1440 255 ffffffffffffffffffffffff 255 11 255 255";
  const auto wire = id + " " + longest + proof;
  assert(wire.size() == 150 && wire.size() <= maxCommand && decode(longest));
  assert(command.options.motion == 11 && command.options.minutes == 1440 && command.zone.id == 255);
  const auto http = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(wire.size()) + "\r\n\r\n" + wire;
  Response response;
  assert(response.feed(http.data(), http.size()) && response.complete() && wire == response.body());

  LightBank bank;
  State whole{};
  whole.count = 270;
  whole.channels = 7;
  whole.master = 91;
  whole.level = 73;
  whole.colors[0] = 0xff331000;
  State states[9];
  for (uint8_t i = 0; i < 9; ++i) {
    states[i] = whole;
    states[i].count = 30;
    states[i].zone = Zone{i, uint16_t(i * 30), 30};
  }
  auto read = [&](const Zone& zone, State& value) {
    if (zone.id >= 9) return false;
    value = zone.present() ? states[zone.id] : whole;
    return true; // The bank must independently reject an unexpected range.
  };
  unsigned writes = 0;
  auto write = [&](const Zone& zone, Action action, const Options& opt) {
    assert(zone.id < 9);
    State& target = zone.present() ? states[zone.id] : whole;
    assert(target.zone.same(zone));
    ++writes;
    if (action == Action::End) target.on = false;
    else if (action == Action::Start) target.on = true;
    else if (action == Action::Level) target.level = opt.level;
    else if (action == Action::Look) {
      target.level = opt.level;
      target.temperature = opt.temperature;
      memcpy(target.colors, opt.colors, sizeof(target.colors));
    } else assert(false);
    for (auto& s : states) s.preset = 0;
    return true;
  };
  Text result{};
  uint64_t now = 1781234567000ULL;
  auto send = [&](const std::string& scope, const std::string& op) {
    assert(decode(scope + op, op == "VIEW"));
    return bank.execute(command, now, result, write, read);
  };
  const std::string a = "Z2:60:30 ", b = "Z3:90:30 ";
  auto run = [&](const std::string& scope, const std::string& op) {
    assert(send(scope, "VIEW"));
    return send(scope, op);
  };
  assert(!send("Z2:61:30 ", "VIEW") && !send("Z2:60:31 ", "VIEW"));
  assert(!send("Z255:60:30 ", "VIEW"));
  // Matching appearance on two sections does not make a proof portable.
  assert(send(a, "VIEW") && !send(b, "LEVEL 0 42") && !send(a, "LEVEL 0 42"));
  assert(send(a, "VIEW"));
  states[2].output.pins[0] = 12;
  assert(!send(a, "END 0"));
  assert(send(a, "VIEW"));
  states[2].reversed = true;
  assert(!send(a, "LEVEL 0 42") && writes == 0);
  assert(run(a, "LEVEL 0 42"));
  assert(!strcmp(result, "LIGHT 91 30 7 42 0 ff331000 0 none Z2:60:30 1 1"));
  assert(states[2].master == 91 && states[3].level == 73 && whole.level == 73);
  assert(run(a, "END 0") && !states[2].on && states[3].on);
  assert(!strcmp(result, "LIGHT 91 30 7 42 0 ff331000 0 none Z2:60:30 0 1"));
  const std::string look = "LOOK 0 240 ff00aa0800ff000000000000 121 3 123 255";
  assert(!run(a, "LEVEL 0 50") && !run(a, look) && !run(a, "END 1"));
  assert(!bank.waiting() && writes == 2);
  states[2].master = 0;
  assert(!send(a, "VIEW") && !send(a, "START") && writes == 2);
  states[2].master = 91;
  assert(run(a, "START") && !run(a, "START") && states[2].level == 42);
  assert(run(a, look) && states[2].reversed);
  assert(!strcmp(result, "LIGHT 91 30 7 240 121 ff00aa08 0 none Z2:60:30 1 1"));
  assert(states[3].colors[0] == 0xff331000 && writes == 4);
  states[2].channels = 1;
  assert(!run(a, look) && writes == 4);

  // Section timers neither take over nor cancel a whole-controller timer.
  assert(run("", "END 1") && !send(a, "VIEW") && !send(a, "CANCEL"));
  assert(run("", "CANCEL") && run(a, "END 1") && !send("", "VIEW"));
  assert(!strcmp(result, "LIGHT 91 30 1 240 121 ff00aa08 1781234627 end Z2:60:30 1 1"));
  assert(!run(b, "CANCEL") && run(b, "LEVEL 1 86"));
  assert(send(a, "VIEW") && !send(b, "CANCEL") && run(a, "CANCEL"));
  assert(bank.waiting());
  bank.tick(now + 60000, true, write, read);
  assert(!bank.waiting() && states[2].on && states[3].level == 86 && writes == 5);
  now += 61000;
  assert(run(a, "END 1") && run(b, "END 1"));
  states[2].output.order++;
  bank.tick(now + 60000, true, write, read);
  assert(!bank.waiting() && states[2].on && !states[3].on && writes == 6);
  now += 61000;
  assert(run(b, "START"));
  for (auto& s : states) s.preset = 37;
  auto scope = [](unsigned i) {
    return "Z" + std::to_string(i) + ":" + std::to_string(30 * i) + ":30 ";
  };
  for (unsigned i = 0; i < 8; ++i) assert(run(scope(i), "LEVEL 1 123"));
  assert(!run(scope(8), "END 1"));
  assert(run(scope(0), "CANCEL") && run(scope(8), "END 1"));
  bank.tick(now + 60000, true, write, read);
  assert(writes == 15 && !bank.waiting() && states[0].level == 73 && !states[8].on);
  for (unsigned i = 1; i < 8; ++i) assert(states[i].level == 123);
  now += 61000;
  assert(run(a, "END 1") && run(b, "END 1"));
  bank.tick(now + 1, false, write, read);
  bank.tick(now + 60000, true, write, read);
  assert(writes == 15 && !bank.waiting());

  // A segment being switched off does not toggle WLED's master. Even if
  // every light is dark, START affects just the reviewed segment.
  now += 61000;
  for (auto& s : states) s.on = false;
  assert(run(a, "START") && states[2].on && whole.master == 91);
  for (unsigned i = 0; i < 9; ++i) assert(states[i].on == (i == 2));
  assert(run(a, "END 0") && !states[2].on && whole.master == 91);
  assert(run(a, "START") && run(b, "START"));

  // A pending WLED sync retry or global fade blocks direct writes. A
  // timer can wait briefly, but may never cross its three-second deadline.
  assert(run(a, "END 1") && run(b, "LEVEL 1 37"));
  states[2].writable = false;
  bank.tick(now + 60000, true, write, read);
  assert(states[2].on && states[3].level == 37 && bank.waiting());
  states[2].writable = true;
  bank.tick(now + 60250, true, write, read);
  assert(!states[2].on && writes == 21 && !bank.waiting());
  now += 61000;
  assert(run(a, "START") && run(a, "END 1"));
  states[2].writable = false;
  bank.tick(now + 60000, true, write, read);
  states[2].writable = true;
  bank.tick(now + 63001, true, write, read);
  assert(states[2].on && writes == 22 && !bank.waiting());
  now += 64000;
  states[2].writable = false;
  assert(!run(a, "END 0") && !run(a, "END 1") && !run(a, "LEVEL 0 88"));
  states[2].writable = true;
  assert(run(a, "END 1"));
  states[2].output.correctWB = true;
  bank.tick(now + 60000, true, write, read);
  assert(states[2].on && writes == 22 && !bank.waiting());
}

namespace {
constexpr uint64_t epoch = 1781234567000ULL;
constexpr uint8_t owner[16] = {1,2,3,4,5};

struct Flash final : TimerStorage {
  std::string bytes;
  unsigned saves = 0, loads = 0;
  bool full = false, failRead = false, failWrite = false;
  bool wrongReadback = false, failAfterSave = false;
  bool available() const override { return !full; }
  bool load(void* data, size_t capacity, size_t& size) override {
    ++loads;
    if (failRead || bytes.size() > capacity) return false;
    size = bytes.size();
    if (size) memcpy(data, bytes.data(), size);
    return true;
  }
  bool save(const void* data, size_t size) override {
    ++saves;
    if (failWrite || (full && size > bytes.size())) return false;
    bytes.assign(static_cast<const char*>(data), size);
    if (wrongReadback && size) {
      bytes[size - 1] ^= 1;
      wrongReadback = false;
    }
    if (failAfterSave) { failAfterSave = false; return false; }
    return true;
  }
};

struct House {
  Flash flash;
  LightBank bank;
  State master, zones[8];
  unsigned writes = 0;
  uint64_t now = epoch;
  Text text{};
  bool expectEmpty = false;
  House() {
    master.count = 240;
    master.level = 87;
    master.master = 152;
    master.channels = 7;
    master.colors[0] = 0xabcdef02;
    master.output.length = 120;
    master.output.pins[0] = 14;
    master.route = master.output.extend(master.route);
    for (uint8_t i = 0; i < 8; ++i) {
      zones[i] = master;
      zones[i].count = 30;
      zones[i].zone = Zone{i, uint16_t(30*i), 30};
    }
  }
  bool boot(const uint8_t (&id)[16] = owner) {
    bank = LightBank{};
    return bank.begin(&flash, id);
  }
  State& state(const Zone& z) { return z.present() ? zones[z.id] : master; }
  auto read() {
    return [this](const Zone& z, State& live) {
      assert(z.id < 8);
      live = state(z);
      return live.master != 0;
    };
  }
  auto write() {
    return [this](const Zone& z, Action action, const Options& options) {
      if (expectEmpty) assert(flash.bytes.empty());
      ++writes;
      auto& s = state(z);
      if (action == Action::End) {
        if (z.present()) s.on = false;
        else s.master = 0;
      } else if (action == Action::Level) (z.present() ? s.level : s.master) = options.level;
      else {
        assert(action == Action::Look);
        s.level = options.level;
        memcpy(s.colors, options.colors, sizeof(s.colors));
      }
      for (auto& zone : zones) zone.preset = 0;
      return true;
    };
  }
  void tick(uint64_t delta, bool safe = true, uint64_t delay = 0) {
    now = epoch + delta;
    bank.tick(now, safe, write(), read(), [=] { return epoch + delta + delay; });
  }
  bool send(const std::string& op, int section = -1) {
    const std::string id = "1234567890abcdef0123456789abcdef";
    const std::string scope = section < 0 ? "" : "Z" + std::to_string(section) + ":" +
        std::to_string(30*section) + ":30 ";
    const std::string line = id + " " + scope + op + (op == "VIEW" ? "" : " " + id) + " 1781234567899";
    Command c{};
    assert(parse(line.data(), line.size(), c));
    return bank.execute(c, now, text, write(), read());
  }
  bool request(const std::string& op, int section = -1) {
    return send("VIEW", section) && send(op, section);
  }
};

void persistenceTests() {
  const std::string id = "1234567890abcdef0123456789abcdef";
  const std::string suffix = " " + id + " 1781234567899";
  Command command{};
  for (const auto* op : {"KEND 0", "Z1:0:20 KEND 0", "KLEVEL 0 100", "KKLEVEL 1 91",
      "KEND 1441", "KCANCEL", "KSTART", "KVIEW", "KEND 01", "KEND 1 80", "KEEP 15",
      "KLOOK 0 1 ffffffffffffffffffffffff 256 0 0 0"}) {
    const auto raw = id + " " + op + suffix;
    assert(!parse(raw.data(), raw.size(), command));
  }
  const auto max = id + " Z255:10000:55535 KLOOK 1440 255 ffffffffffffffffffffffff 255 11 255 255" + suffix;
  assert(max.size() == 151 && parse(max.data(), max.size(), command));
  assert(command.keep && command.action == Action::Look && command.options.minutes == 1440);
  const auto old = id + " LEVEL 1 10" + suffix;
  assert(parse(old.data(), old.size(), command) && !command.keep);

  House h;
  assert(!h.bank.persistent() && !h.request("KEND 1"));
  assert(h.boot() && h.bank.persistent() && h.bank.supportsTimers());
  assert(!h.bank.awaitingClock() && !h.bank.resumedTimers() && !h.bank.skippedTimers());
  assert(h.request("KLEVEL 1 97"));
  assert(!strcmp(h.text, "LIGHT 152 240 7 87 0 abcdef02 1781234627 level keep"));
  const auto stored = h.flash.bytes;
  assert(!stored.empty() && h.flash.saves == 1 && h.flash.loads == 2);
  assert(h.boot() && h.bank.awaitingClock() && !h.bank.resumedTimers());
  h.bank.tick(0, false, h.write(), h.read());
  assert(!h.send("VIEW") && h.bank.awaitingClock() && h.flash.bytes == stored);
  h.tick(10000);
  assert(!h.bank.awaitingClock() && h.bank.resumedTimers() == 1 && !h.bank.skippedTimers());
  assert(h.send("VIEW") && !strcmp(h.text, "LIGHT 152 240 7 87 0 abcdef02 1781234627 level keep"));
  for (unsigned i = 11000; i < 60000; i += 250) h.tick(i);
  assert(!h.writes && h.flash.saves == 1 && h.flash.loads == 3);
  h.expectEmpty = true;
  h.tick(60000);
  assert(h.writes == 1 && h.master.master == 97 && !h.bank.waiting() && h.flash.saves == 2);
  assert(h.boot() && !h.bank.waiting());
  h.tick(61000);
  assert(h.writes == 1);

  House mixed;
  assert(mixed.boot() && mixed.request("KEND 1", 0));
  assert(!strcmp(mixed.text, "LIGHT 152 30 7 87 0 abcdef02 1781234627 end Z0:0:30 1 0 keep"));
  assert(mixed.request("KLOOK 2 120 ff00aa0800ff000000000000 121 3 123 255", 1));
  assert(mixed.request("KEND 2", 2) && mixed.request("LEVEL 2 30", 3));
  assert(!strstr(mixed.text, "keep") && mixed.flash.saves == 3);
  assert(mixed.boot());
  mixed.zones[2].output.pins[0]++;
  mixed.tick(60000); // exactly due on first trusted contact is missed
  assert(mixed.bank.resumedTimers() == 1 && mixed.bank.skippedTimers() == 2);
  assert(!mixed.writes && mixed.flash.saves == 4 && mixed.send("VIEW", 3) && strstr(mixed.text, "none"));
  assert(mixed.send("VIEW", 1) && strstr(mixed.text, "1781234687 look Z1:30:30 1 0 keep"));
  mixed.expectEmpty = true;
  mixed.tick(120000);
  assert(mixed.writes == 1 && mixed.zones[1].colors[0] == 0xff00aa08 && mixed.zones[1].level == 120);
  assert(mixed.zones[0].on && mixed.zones[2].on && mixed.zones[3].level == 87);

  House parallel;
  for (auto& s : parallel.zones) s.preset = 7;
  assert(parallel.boot());
  for (int i = 0; i < 8; ++i) assert(parallel.request("KEND 1", i));
  assert(parallel.flash.bytes.size() <= TimerImage::capacity && parallel.flash.saves == 8);
  assert(parallel.boot());
  parallel.tick(2000);
  assert(parallel.bank.resumedTimers() == 8 && !parallel.bank.skippedTimers());
  parallel.expectEmpty = true;
  parallel.tick(60000);
  assert(parallel.writes == 8 && parallel.flash.saves == 9);
  for (auto& s : parallel.zones) assert(!s.on);

  // A different physical bus in the second half of the run matters even
  // though the first bus, total count and channel mask remain identical.
  House moved;
  Output second = moved.master.output;
  second.start = 120;
  second.pins[0] = 12;
  const auto first = moved.master.route;
  moved.master.route = second.extend(first);
  assert(moved.boot() && moved.request("KEND 1") && moved.boot());
  second.pins[0] = 13;
  moved.master.route = second.extend(first);
  moved.tick(2000);
  assert(!moved.writes && !moved.bank.waiting() && moved.bank.skippedTimers() == 1);
  assert(moved.flash.bytes.empty() && !moved.bank.resumedTimers());

  for (int mode = 0; mode < 9; ++mode) {
    House stale;
    assert(stale.boot() && stale.request("KEND 1") && stale.boot());
    if (mode == 0) stale.master.master = 0;
    if (mode == 1) stale.master.colors[2]++;
    if (mode == 2) stale.master.reversed = true;
    if (mode == 3) stale.master.preset = 10;
    if (mode == 4) stale.tick(63000); // missed during reboot
    if (mode == 5) stale.bank.tick(epoch - 1, true, stale.write(), stale.read());
    if (mode == 6) stale.tick(100, false);
    if (mode == 7) { stale.tick(200); stale.tick(199); } // UTC rolled back after validation
    if (mode == 8) assert(stale.bank.invalidate()); // master off or bus rebuild
    stale.tick(500);
    assert(!stale.bank.waiting() && stale.flash.bytes.empty() && !stale.writes);
  }
  House delayed;
  assert(delayed.boot() && delayed.request("KEND 1"));
  delayed.tick(60000, true, 3001);
  assert(!delayed.writes && delayed.flash.bytes.empty() && !delayed.bank.waiting());
  House interrupted;
  assert(interrupted.boot() && interrupted.request("KEND 1") && interrupted.boot());
  interrupted.tick(59995, true, 5);
  assert(!interrupted.writes && !interrupted.bank.waiting() && interrupted.bank.skippedTimers() == 1);

  // A temporary timer may clear the shared preset on a sibling whose
  // timer is kept. The reboot guard must still match that updated state.
  House siblings;
  for (auto& zone : siblings.zones) zone.preset = 8;
  assert(siblings.boot() && siblings.request("KEND 2", 1) && siblings.request("LEVEL 1 55", 0));
  siblings.tick(60000);
  assert(siblings.writes == 1 && siblings.flash.saves == 2 && siblings.boot());
  siblings.tick(90000);
  assert(siblings.bank.resumedTimers() == 1 && !siblings.zones[1].preset);
  siblings.tick(120000);
  assert(siblings.writes == 2 && !siblings.zones[1].on && siblings.flash.bytes.empty());

  // Unknown versions, truncated/trailing/corrupt records and a record bound
  // to another board never authorize a state change.
  for (unsigned i = 0; i < stored.size() + 3; ++i) {
    House corrupt;
    corrupt.flash.bytes = stored;
    uint8_t binding[16];
    memcpy(binding, owner, sizeof(binding));
    if (i < stored.size()) corrupt.flash.bytes[i] ^= 1;
    else if (i == stored.size()) corrupt.flash.bytes.pop_back();
    else if (i == stored.size() + 1) corrupt.flash.bytes.push_back('!');
    else binding[15]++;
    assert(!corrupt.boot(binding) && !corrupt.bank.persistent() && !corrupt.bank.waiting());
    corrupt.tick(60000);
    assert(!corrupt.writes && corrupt.flash.bytes.empty());
  }
}

void faultTests() {
  // Failure to open NVS is different from a successfully read empty key.
  // Don't tell the phone there is no timer that might run on the next boot.
  House unavailable;
  assert(unavailable.boot() && unavailable.request("KEND 1"));
  unavailable.bank = LightBank{};
  assert(!unavailable.bank.begin(nullptr, owner));
  assert(!unavailable.send("VIEW") && !unavailable.bank.invalidate());
  assert(unavailable.boot());
  unavailable.tick(1000);
  assert(unavailable.send("VIEW") && strstr(unavailable.text, "keep"));


  House scarce;
  assert(scarce.boot() && scarce.request("KEND 1", 1));
  const auto previous = scarce.flash.bytes;
  scarce.flash.failWrite = true;
  assert(!scarce.request("KEND 2", 2));
  scarce.flash.failWrite = false;
  assert(previous == scarce.flash.bytes && scarce.bank.waiting());
  scarce.flash.full = true;
  assert(scarce.boot() && !scarce.bank.persistent() && scarce.bank.supportsTimers());
  scarce.tick(1);
  assert(scarce.send("VIEW", 1) && strstr(scarce.text, "keep"));
  assert(!scarce.request("KEND 1", 0) && scarce.flash.bytes == previous);
  assert(scarce.request("END 1", 0) && scarce.flash.bytes == previous);
  assert(scarce.request("CANCEL", 1) && scarce.flash.bytes.empty() && !scarce.bank.supportsTimers());
  assert(scarce.bank.waiting() && scarce.boot() && !scarce.bank.waiting());

  House uncertain;
  assert(uncertain.boot() && uncertain.request("KEND 1"));
  uncertain.flash.failWrite = true;
  assert(!uncertain.request("CANCEL") && !uncertain.send("VIEW") && !uncertain.bank.persistent());
  uncertain.tick(60000);
  assert(!uncertain.writes && !uncertain.bank.waiting());
  // A failed removal was never acknowledged. No repeat writes per tick.
  const auto attempts = uncertain.flash.saves;
  uncertain.tick(61000);
  assert(uncertain.flash.saves == attempts);

  House corrupt;
  assert(corrupt.boot());
  corrupt.flash.wrongReadback = true;
  assert(!corrupt.request("KEND 1") && !corrupt.bank.waiting() && corrupt.flash.bytes.empty());
  corrupt.flash.failAfterSave = true;
  assert(!corrupt.request("KLEVEL 1 30") && !corrupt.bank.waiting() && corrupt.flash.bytes.empty());
  assert(corrupt.request("KEND 1", 0) && corrupt.request("KEND 2", 1));
  corrupt.flash.wrongReadback = true;
  corrupt.tick(60000);
  assert(!corrupt.writes && !corrupt.bank.waiting() && corrupt.flash.bytes.empty());

  House broken;
  assert(broken.boot() && broken.request("KEND 1"));
  broken.flash.failRead = true;
  broken.tick(60000);
  assert(!broken.writes && !broken.bank.waiting() && !broken.bank.persistent());
  assert(!broken.send("VIEW"));
  broken.flash.failRead = false;
  assert(broken.boot() && !broken.bank.waiting());

  House readFailure;
  assert(readFailure.boot() && readFailure.request("KEND 1"));
  readFailure.flash.failRead = true;
  assert(!readFailure.boot() && !readFailure.bank.persistent() && !readFailure.bank.waiting());
  readFailure.tick(60000);
  assert(!readFailure.writes);

  House offline;
  assert(offline.boot() && offline.request("KEND 1", 0) && offline.request("END 1", 1));
  offline.bank.tick(epoch + 1000, true, offline.write(), offline.read(),
      [] { return epoch + 1000; }, false);
  assert(offline.flash.saves == 1 && !offline.flash.bytes.empty());
  offline.bank.tick(epoch + 60000, true, offline.write(), offline.read(),
      [] { return epoch + 60000; }, false);
  assert(offline.writes == 1 && !offline.zones[0].on && offline.zones[1].on);

  for (bool late : {false, true}) {
    House paused;
    assert(paused.boot() && paused.request("KEND 1"));
    paused.bank.tick(0, true, paused.write(), paused.read(), [] { return 0ULL; }, false);
    assert(paused.bank.waiting() && !paused.send("VIEW"));
    paused.tick(late ? 60000 : 59000);
    paused.tick(60001);
    assert(!paused.bank.waiting() && paused.writes == (late ? 0u : 1u) && paused.flash.bytes.empty());
  }
}
} // namespace

static void timedTests() {
  const std::string id(32, 'a'), next(32, 'b');
  const std::string read = id + " CLOCK 1781234567000";
  const std::string proof = " " + id + " 1781234568000";
  const std::string when = "1781234565500";
  const std::string turnOn = next + " ONAT " + when + proof;
  const std::string turnOff = next + " OFFAT " + when + proof;
  constexpr uint64_t now = 1781234563000ULL;
  constexpr uint32_t uptime = UINT32_MAX - 500;
  Command check{}, on{}, off{}, send{};
  assert(parse(read.data(), read.size(), check) && check.action == Action::Clock);
  assert(parse(turnOn.data(), turnOn.size(), on) && on.timed() && on.at == now + 2500);
  assert(parse(turnOff.data(), turnOff.size(), off) && off.timed());
  for (const auto& bad : {id + " Z0:0:60 CLOCK 1781234567000",
        id + " Z0:0:60 ONAT " + when + proof, id + " ONAT 1781234568000" + proof,
        id + " OFFAT -781234565500" + proof, id + " OFFAT 1781234565" + proof,
        id + " ONAT" + proof, id + " ONAT " + when + " 1781234568000"})
    assert(!parse(bad.data(), bad.size(), send));
  using Step = TimedPower::Step;
  for (bool requested : {true, false}) {
    Gate gate;
    TimedPower timed;
    const auto& command = requested ? on : off;
    bool actual = !requested;
    auto readMaster = [&] { return actual; };
    auto write = [&](bool value) { actual = value; };
    assert(gate.apply(command, now, true, readMaster, write) == Result::Busy && actual != requested);
    assert(!timed.arm(gate, command, now, uptime, true, actual)); // no review
    assert(timed.review(gate, check, now - 1000, true, actual));
    assert(timed.arm(gate, command, now, uptime, true, actual));
    assert(timed.poll(now + 2499, uptime + 2499, true, actual, send) == Step::Waiting);
    assert(timed.needsPoll(now + 2500, uptime + 2500, actual));
    assert(timed.poll(now + 2500, uptime + 2500, true, actual, send) == Step::Due);
    assert(!timed.waiting() && actual != requested && send.at == now + 2500);
    assert(gate.apply(send, now + 2500, true, readMaster, write) == (requested ? Result::On : Result::Off));
    assert(actual == requested && gate.apply(send, now + 2510, true, readMaster, write) == Result::Busy);
    assert(!timed.arm(gate, command, now, uptime, true, !requested));
  }
  Gate gate;
  TimedPower reviewed;
  assert(reviewed.review(gate, check, now - 1000, true, false));
  auto bad = on;
  bad.proof[0] = 'f';
  for (const auto& c : {bad, off}) {
    auto timed = reviewed;
    assert(!timed.arm(gate, c, now, uptime, true, false));
    assert(!timed.arm(gate, on, now, uptime, true, false)); // consumed
  }
  for (auto offset : {0, 2450}) {
    auto timed = reviewed;
    assert(!timed.arm(gate, on, now + offset, uptime, offset != 0, false));
  }
  assert(reviewed.arm(gate, on, now, uptime, true, false));
  // Missed window, UTC jump, stale monotonic time, unsafe state, local
  // power change and clock loss are terminal. Never apply on a later pass.
  for (auto& reject : {0, 1, 2, 3, 4, 5}) {
    auto timed = reviewed;
    const auto utc = reject == 5 ? 0 : now + (reject == 0 ? 2601 : 2500);
    const auto tick = uptime + (reject == 0 ? 2601 : reject == 1 ? 2000 : reject == 2 ? 4200 : 2500);
    assert(timed.poll(utc, tick, reject != 3, reject == 4, send) == Step::Refused);
    assert(!timed.waiting());
  }
}

int main() {
  timedTests();
  persistenceTests();
  faultTests();
  zoneTests();
  // The ESP32 core can be built without mbedTLS certificate date checks.
  struct Date { int year, mon, day, hour, min, sec; };
  struct Cert { Date valid_from, valid_to; const Cert* next; };
  Cert ca = {{2025, 1, 1, 0, 0, 0}, {2027, 12, 31, 0, 0, 0}, nullptr};
  Cert leaf = {{2026, 1, 1, 0, 0, 1}, {2026, 1, 1, 0, 10, 0}, &ca};
  Validity validity;
  assert(!validity.includes(1767225600)); // No trust yet.
  assert(validity.intersect(&leaf));
  assert(!validity.includes(1767225600)); // 2026-01-01 00:00:00 UTC
  assert(validity.includes(1767225601));
  assert(validity.includes(1767226200));
  assert(!validity.includes(1767226201));
  ca.valid_to = {2026, 1, 1, 0, 0, 10};
  assert(validity.intersect(&ca));
  assert(!validity.includes(1767225611)); // Intermediate or root expired.
  assert(!validity.intersect(static_cast<const Cert*>(nullptr)));

  const std::string id = "1234567890abcdef0123456789abcdef";
  const std::string check = id + " CHECK 1781234567890";
  const std::string on = "2" + id.substr(1) + " ON 1781234567891";
  const std::string off = "3" + id.substr(1) + " OFF 1781234567892";
  Command command{};
  for (const auto& s : {check, on, off}) {
    assert(parse(s.data(), s.size(), command));
    assert(command.id == s.substr(0, 32));
    assert(command.action == (s == check ? Action::Check :
                               s == on ? Action::On : Action::Off));
    assert(command.until == std::stoull(s.substr(s.size() - 13)));
  }
  for (const auto& s : {std::string(), std::string("WAIT"), check + "\n", on + " ",
      "0" + on, "z" + on.substr(1), id + " ON 178123456789",
      id + " ON 17812345678+9", id + " ON 17812345678910",
      id + " ON  1781234567891", id + " on 1781234567891",
      id + " REBOOT 1781234567891", id + std::string(" ON\0 1781234567891", 18)}) {
    assert(!parse(s.data(), s.size(), command));
  }

  // Commands are one-shot. An intervening manual change must survive a replay.
  Gate gate;
  bool power = false;
  int changes = 0;
  auto read = [&]() { return power; };
  auto write = [&](bool value) { power = value; changes++; };
  auto run = [&](const std::string& body, int remaining, bool safe = true) {
    assert(parse(body.data(), body.size(), command));
    return gate.apply(command, command.until - remaining, safe, read, write);
  };
  assert(run(check, 5000) == Result::Off && changes == 0);
  assert(run(on, 15000) == Result::Busy && changes == 0);
  assert(run(on, 2000) == Result::On && changes == 1);
  power = false;
  assert(run(on, 1000) == Result::Busy && !power && changes == 1);
  assert(run(on.substr(0, on.size() - 1) + "3", 1000) == Result::Busy);
  assert(run(off, 2000) == Result::Off && changes == 1);
  assert(run(check, 1000) == Result::Busy);
  const auto next = id + " ON 1781234567900";
  assert(run(next, 0) == Result::Busy);
  assert(run(next, -1) == Result::Busy);
  assert(run(next, 400, false) == Result::Busy);
  assert(run(next, 200) == Result::Busy && changes == 1);
  const auto later = "4" + id.substr(1) + " ON 1781234567910";
  assert(parse(later.data(), later.size(), command));
  // Return the observed state, even for an ineffective write.
  assert(gate.apply(command, command.until - 50, true, read, [](bool){}) == Result::Off);

  // Unavailable storage must not prevent an ordinary power check or
  // pairing. Off still works, but cannot confirm withdrawal of a timer.
  for (bool available : {true, false}) {
    House h;
    h.now = 1781234563000ULL;
    assert(h.boot() && h.request("KEND 1"));
    if (!available) {
      h.bank = LightBank{};
      assert(!h.bank.begin(nullptr, owner));
    }
    Gate powerGate;
    bool actual = false;
    auto request = [&](const std::string& body) {
      Command c{};
      assert(parse(body.data(), body.size(), c));
      return h.bank.power(powerGate, c, h.now, true, [&] { return actual; }, [&](bool value) {
        if (!value) assert(h.flash.bytes.empty() == available);
        actual = value;
      });
    };
    assert(request(check) == Result::Off && !actual && !h.flash.bytes.empty());
    assert(request(on) == Result::On && actual);
    assert(request(off) == (available ? Result::Off : Result::Busy));
    assert(!actual && !h.bank.waiting());
    assert(request(id + " CHECK 1781234567893") == Result::Off);
    assert(request("2" + id.substr(1) + " OFF 1781234567894") == (available ? Result::Off : Result::Busy));
  }

  // The controller also binds a lighting write to the inspected appearance.
  // A new relay approval alone cannot override a local edit.
  Lighting lighting;
  State live{};
  live.count = 60;
  live.channels = 7;
  live.master = 91;
  live.level = 73;
  live.colors[0] = 0xff331000;
  Text result{};
  int mutations = 0;
  auto apply = [&](Action action, const Options& opt) {
    ++mutations;
    if (action == Action::End) live.master = 0;
    if (action == Action::Level) live.master = opt.level;
    if (action == Action::Look) {
      live.level = opt.level;
      memcpy(live.colors, opt.colors, sizeof(live.colors));
      if (opt.temperature < 256) live.temperature = opt.temperature;
    }
    return true;
  };
  auto inspect = [&](State& state){ state = live; return true; };
  const uint64_t start = 1781234567000ULL;
  const std::string suffix = " " + id + " 1781234567899";
  auto decode = [&](std::string op) {
    auto raw = id + " " + op + (op == "VIEW" ? " 1781234567898" : suffix);
    return parse(raw.data(), raw.size(), command);
  };
  auto execute = [&](std::string op, unsigned elapsed = 0) {
    assert(decode(op));
    return lighting.execute(command, start + elapsed, live, result, apply, inspect);
  };
  const std::string look = "LOOK 0 240 ff00aa0800ff000000000000 121 3 123 255";
  for (const auto* bad : {"END 0", "END 1441", "CANCEL 0", "LEVEL 01 255", "LEVEL 1 0",
      "LEVEL 0 256", "LOOK 0 1 ffffffffffffffffffffffff 257 1 0 0",
      "LOOK 0 1 00000000ffffffffffffffff 0 1 0 0",
      "LOOK 0 1 ffffffffffffffffffffffff 0 12 0 0",
      "LOOK 0 1 fffffffffffffffffffffffG 0 1 0 0"}) assert(!decode(bad));
  assert(!execute(look));
  assert(execute("VIEW") && !strcmp(result, "LIGHT 91 60 7 73 0 ff331000 0 none"));
  assert(decode(look));
  command.proof[0] = 'a';
  assert(!lighting.execute(command, start, live, result, apply, inspect));
  assert(!execute(look));
  assert(execute("VIEW") && !execute(look, 30000));
  assert(execute("VIEW"));
  live.speed++;
  assert(!execute(look));
  assert(execute("VIEW"));
  live.custom++;
  assert(!execute(look));
  live.channels = 1;
  assert(execute("VIEW") && !execute("LOOK 0 80 000000ff0000000000000000 256 0 0 0"));
  live.channels = 3;
  assert(execute("VIEW") && !execute(look));
  live.channels = 7;
  assert(mutations == 0 && execute("VIEW") && execute(look));
  assert(!strcmp(result, "LIGHT 91 60 7 240 121 ff00aa08 0 none"));
  assert(!execute(look) && mutations == 1);
  assert(execute("VIEW") && execute("END 1"));
  assert(!strcmp(result, "LIGHT 91 60 7 240 121 ff00aa08 1781234627 end"));
  assert(execute("VIEW") && !execute("LEVEL 0 47") && lighting.waiting());
  assert(execute("VIEW") && execute("CANCEL") && !lighting.waiting());
  assert(execute("VIEW") && !execute("CANCEL"));
  assert(execute("VIEW") && execute("END 1"));
  live.colors[1]++;
  lighting.tick(start + 200, true, live, apply);
  assert(!lighting.waiting());
  assert(execute("VIEW") && execute("END 1"));
  lighting.tick(0, false, live, apply);
  assert(!lighting.waiting());
  assert(execute("VIEW") && execute("END 1"));
  lighting.tick(start + 63001, true, live, apply);
  assert(!lighting.waiting() && mutations == 1);
  assert(execute("VIEW") && execute("LEVEL 1440 9"));
  lighting.tick(start + 86399999, true, live, apply);
  assert(lighting.waiting() && live.master == 91);
  lighting.tick(start + 86400000, true, live, apply);
  assert(!lighting.waiting() && live.master == 9);
  assert(execute("VIEW") && execute("END 1"));
  lighting.tick(start + 60000, true, live, apply);
  lighting.tick(start + 60100, true, live, apply);
  assert(mutations == 3 && !live.master && !lighting.waiting());

  // The only response format accepted on a persistent TLS session is a
  // complete length-delimited HTTP/1.1 200 with no other body encodings.
  const std::string status = "HTTP/1.1 200 OK\r\n";
  const std::string good = status + "Content-Type: text/plain\r\n"
      "cache-control: no-store\r\ncontent-LENGTH: 52\r\n\r\n" + check;
  for (size_t split = 1; split < good.size(); split++) {
    Response response;
    assert(response.feed(good.data(), split) && !response.complete());
    assert(response.feed(good.data() + split, good.size() - split));
    assert(response.complete() && check == response.body());
    assert(!response.feed("?", 1));
  }
  for (const auto& bad : {"HTTP/1.1 302 Found\r\nContent-Length: 2\r\n\r\nOK",
                          "HTTP/1.1 200 OK\r\n\r\nWAIT",
                          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK!",
                          "HTTP/1.1 200 OK\r\nContent-Length: 52x\r\n\r\n",
                          "HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n",
                          "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\nOK",
                          "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nWAIT"}) {
    Response response;
    assert(!response.feed(bad, strlen(bad)));
  }
  Response response;
  auto huge = status + "X: " + std::string(2000, 'a') + "\r\n\r\n";
  assert(!response.feed(huge.data(), huge.size()));
}
