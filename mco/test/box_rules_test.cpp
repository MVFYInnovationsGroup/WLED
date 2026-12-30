// SPDX-License-Identifier: EUPL-1.2
// How a locked box closes WLED's other ways in: which web requests its guard
// refuses, which network switches it turns off, whether E1.31, Art-Net and
// DDP pixels get through, and what it tells an app that looks for it. The
// device glue in BoxLock.h only copies WLED's state in and out of these.
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include "BoxRules.h"

using namespace mco_power::rules;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

namespace {

// Every way a request can reach the guard, and every state of the box.
constexpr bool both[] = {false, true};

WebAsk fromHome(const char* url) { return {url, false, false}; }
WebAsk fromLoopback(const char* url) { return {url, true, false}; }
WebAsk fromSetupAp(const char* url) { return {url, false, true}; }

// The app paths at be24e5d0, in its order.
const char* const appPaths[] = {"/json",       "/json/state",  "/json/si",    "/json/info", "/json/eff",
                                "/json/pal",   "/json/fxdata", "/json/palx",  "/json/live", "/json/nodes",
                                "/presets.json", "/win",       "/ws"};

// Near misses: close to an app path, but none of them.
const char* const notAppPaths[] = {"",           "/",           "/json/",       "/json/state/", "/JSON",
                                   "/Json/state", "/json/cfg",  "/jsonx",       "/json/statex", "/json/state/x",
                                   "/json/info/", "/presets.json/x", "/presets",  "/win/",        "/win&T=1",
                                   "/ws/",        "/wsx",       "json",         "/settings",    "/settings/wifi",
                                   "/edit",       "/reset",     "/cfg.json"};

const char* const updatePaths[] = {"/update", "/UPDATE/x", "/Update", "/uPdAtE", "/updatex", "/update/",
                                   "/update?x", "/updatebootloader"};

// The case names below are those of the plan's Task 11.

void update_paths_refused_even_from_loopback() {
  for (const char* url : updatePaths)
    for (bool owned : both)
      for (bool apps : both) {
        const BoxView box{owned, apps};
        CHECK(refused(fromLoopback(url), box));
        CHECK(refused(fromSetupAp(url), box));
        CHECK(refused(fromHome(url), box));
        CHECK(refused({url, true, true}, box));
      }
  // Only a path that starts with /update is WLED's update page.
  for (const char* url : {"/updat", "/xupdate", "/upd", "update", "/json/update"}) {
    CHECK(!refused(fromLoopback(url), {true, false}));
    CHECK(refused(fromHome(url), {true, true}));
  }
}

void loopback_admitted() {
  for (const char* url : {"/", "/settings", "/settings/wifi", "/json/cfg", "/json", "/win", "/ws", "/edit", ""})
    for (bool owned : both)
      for (bool apps : both) {
        CHECK(!refused(fromLoopback(url), {owned, apps}));
        CHECK(!refused({url, true, true}, {owned, apps}));
      }
}

void unowned_on_setup_ap_admitted_owned_refused() {
  for (const char* url : {"/", "/settings/wifi", "/json/cfg", "/json/state", "/edit"}) {
    // A box nobody owns yet gets its Wi-Fi over its own setup network.
    CHECK(!refused(fromSetupAp(url), {false, false}));
    CHECK(!refused(fromSetupAp(url), {false, true}));
    // An owned box is locked there too.
    CHECK(refused(fromSetupAp(url), {true, false}));
    // Not over the setup network, an unowned box is as locked as an owned one.
    CHECK(refused(fromHome(url), {false, false}));
  }
  // With the apps on, an owned box admits only the app paths there.
  CHECK(!refused(fromSetupAp("/json/state"), {true, true}));
  CHECK(refused(fromSetupAp("/settings/wifi"), {true, true}));
  CHECK(refused(fromSetupAp("/json/cfg"), {true, true}));
}

void apps_off_refuses_every_app_path() {
  for (const char* url : appPaths) {
    CHECK(appPath(url));
    for (bool owned : both) CHECK(refused(fromHome(url), {owned, false}));
  }
  for (const char* url : notAppPaths) CHECK(refused(fromHome(url), {true, false}));
}

void apps_on_admits_exactly_app_paths() {
  CHECK(sizeof(appPaths) / sizeof(appPaths[0]) == 13);
  for (const char* url : appPaths) {
    CHECK(appPath(url));
    for (bool owned : both) CHECK(!refused(fromHome(url), {owned, true}));
  }
  for (const char* url : notAppPaths) {
    CHECK(!appPath(url));
    for (bool owned : both) CHECK(refused(fromHome(url), {owned, true}));
  }
  // Not even the apps reach the update page.
  for (const char* url : updatePaths) CHECK(!appPath(url));
}

OtherWays allOpen() { return {true, true, true, true, true, true, true, true, true}; }

bool allClosed(const OtherWays& w) {
  return !w.arduinoOta && !w.serialRx && !w.udp && !w.udpRgb && !w.udp2 && !w.espNow && !w.mqtt && !w.alexa &&
         !w.hue;
}

void close_other_ways_apps_off_clears_all() {
  OtherWays ways = allOpen();
  closeOtherWays(ways, false);
  CHECK(allClosed(ways));
  // WLED opens them again after a reconnect, so this runs on every pass.
  closeOtherWays(ways, false);
  CHECK(allClosed(ways));
  ways = allOpen();
  closeOtherWays(ways, false);
  CHECK(allClosed(ways));
}

void close_other_ways_apps_on_clears_only_ota_and_serial() {
  OtherWays ways = allOpen();
  closeOtherWays(ways, true);
  CHECK(!ways.arduinoOta && !ways.serialRx);
  CHECK(ways.udp && ways.udpRgb && ways.udp2 && ways.espNow && ways.mqtt && ways.alexa && ways.hue);
  // It turns nothing on.
  OtherWays shut{};
  closeOtherWays(shut, true);
  CHECK(allClosed(shut));
  closeOtherWays(shut, false);
  CHECK(allClosed(shut));
}

// As at be24e5d0, the other UDP ports close with the sync port. When the sync
// port is closed WLED reads none of them (udp.cpp:488), so they are left.
void close_other_ways_udp_ports_close_with_the_sync_port() {
  OtherWays ways = allOpen();
  ways.udp = false;
  closeOtherWays(ways, false);
  CHECK(!ways.udp && ways.udpRgb && ways.udp2);
  CHECK(!ways.arduinoOta && !ways.serialRx && !ways.espNow && !ways.mqtt && !ways.alexa && !ways.hue);
  ways = OtherWays{};
  ways.udp = true;
  closeOtherWays(ways, false);
  CHECK(allClosed(ways));
}

void lights_dropped_when_apps_off() {
  CHECK(!admitLights(false));
  CHECK(admitLights(true));
}

void discovery_reply_text() {
  const std::string unowned = R"({"brand":"MCO","mac":"aabbccddeeff","mcoBox":1,"port":5380,"owned":false})";
  const std::string owned = R"({"brand":"MCO","mac":"aabbccddeeff","mcoBox":1,"port":5380,"owned":true})";
  char text[96];
  CHECK(discoveryReply(text, sizeof(text), "aabbccddeeff", 5380, false) == int(unowned.size()));
  CHECK(text == unowned);
  CHECK(discoveryReply(text, sizeof(text), "aabbccddeeff", 5380, true) == int(owned.size()));
  CHECK(text == owned);
  // The largest reply fits the 96 bytes BoxLock.h gives it.
  CHECK(discoveryReply(text, sizeof(text), "ffffffffffff", 65535, false) < int(sizeof(text)));
  CHECK(std::string(text) == R"({"brand":"MCO","mac":"ffffffffffff","mcoBox":1,"port":65535,"owned":false})");
  // Too small: cut and terminated, and the length it needed is returned.
  char small[20];
  std::memset(small, 'x', sizeof(small));
  CHECK(discoveryReply(small, sizeof(small), "aabbccddeeff", 5380, false) == int(unowned.size()));
  CHECK(small == unowned.substr(0, sizeof(small) - 1));
  CHECK(discoveryReply(nullptr, 0, "aabbccddeeff", 5380, true) == int(owned.size()));
}

}  // namespace

int main() {
  update_paths_refused_even_from_loopback();
  loopback_admitted();
  unowned_on_setup_ap_admitted_owned_refused();
  apps_off_refuses_every_app_path();
  apps_on_admits_exactly_app_paths();
  close_other_ways_apps_off_clears_all();
  close_other_ways_apps_on_clears_only_ota_and_serial();
  close_other_ways_udp_ports_close_with_the_sync_port();
  lights_dropped_when_apps_off();
  discovery_reply_text();
  std::cout << "box_rules_test: 10 cases\n";
  return 0;
}
