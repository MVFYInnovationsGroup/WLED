// SPDX-License-Identifier: EUPL-1.2
// How a locked box closes WLED's other ways in: which web requests its guard
// refuses, which network switches it turns off, whether E1.31, Art-Net and
// DDP pixels get through, which state changes other apps may send, and what
// it tells an app that looks for it. The device glue in BoxLock.h only
// copies WLED's state in and out of these.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include "BoxRules.h"

using namespace mco_power::rules;
using mco_power::Allow;
using mco_power::StateGuard;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

namespace {

// Every way a request can reach the guard, and every state of the box.
constexpr bool both[] = {false, true};

WebAsk fromHome(const char* url) { return {url, false, false}; }
WebAsk fromLoopback(const char* url) { return {url, true, false}; }
WebAsk fromSetupAp(const char* url) { return {url, false, true}; }

// The app paths as in the original usermod, in its order, without /win: its
// HTTP API restarts the box (set.cpp:1330-1331), so it is not an app path.
const char* const appPaths[] = {"/json",       "/json/state",  "/json/si",    "/json/info", "/json/eff",
                                "/json/pal",   "/json/fxdata", "/json/palx",  "/json/live", "/json/nodes",
                                "/presets.json", "/ws"};

// Near misses: close to an app path, but none of them.
const char* const notAppPaths[] = {"",           "/",           "/json/",       "/json/state/", "/JSON",
                                   "/Json/state", "/json/cfg",  "/jsonx",       "/json/statex", "/json/state/x",
                                   "/json/info/", "/presets.json/x", "/presets",  "/win/",        "/win&T=1",
                                   "/ws/",        "/wsx",       "json",         "/settings",    "/settings/wifi",
                                   "/edit",       "/reset",     "/cfg.json"};

// Every other route WLED's server answers (wled_server.cpp:243-674, and the
// subpages serveJson and serveSettings tell apart, json.cpp:1359-1375 and
// wled_server.cpp:750-769), and files and pages its fallback serves
// (wled_server.cpp:674-692). None of them is an app path. References in
// this file are to WLED 54ad04bd.
const char* const wledRoutes[] = {
    "/win",           "/edit",          "/edit.htm",       "/liveview",       "/liveview2D",
    "/common.js",     "/iro.js",        "/omggif.js",      "/settings",       "/settings/wifi",
    "/settings/leds", "/settings/ui",   "/settings/sync",  "/settings/time",  "/settings/sec",
    "/settings/dmx",  "/settings/um",   "/settings/2D",    "/settings/pins",  "/settings/lock",
    "/settings/s.js", "/style.css",     "/favicon.ico",    "/skin.css",       "/welcome",
    "/reset",         "/version",       "/uptime",         "/freeheap",       "/u",
    "/teapot",        "/upload",        "/dmxmap",         "/",               "/pixart.htm",
    "/pxmagic.htm",   "/pixelforge.htm", "/cpal.htm",      "/index.htm",      "/json/cfg",
    "/json/net",      "/json/networks", "/json/pins",      "/cfg.json",       "/wsec.json",
    "/palette0.json", "/ledmap.json",   "/description.xml", "/api",           "/generate_204"};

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
  for (const char* url : wledRoutes) CHECK(refused(fromHome(url), {true, false}));
}

void apps_on_admits_exactly_app_paths() {
  CHECK(sizeof(appPaths) / sizeof(appPaths[0]) == 12);
  for (const char* url : appPaths) {
    CHECK(appPath(url));
    for (bool owned : both) CHECK(!refused(fromHome(url), {owned, true}));
  }
  for (const char* url : notAppPaths) {
    CHECK(!appPath(url));
    for (bool owned : both) CHECK(refused(fromHome(url), {owned, true}));
  }
  for (const char* url : wledRoutes) {
    CHECK(!appPath(url));
    for (bool owned : both) CHECK(refused(fromHome(url), {owned, true}));
  }
  // Not even the apps reach the update page.
  for (const char* url : updatePaths) CHECK(!appPath(url));
}

// /win is WLED's HTTP API (wled_server.cpp:687 hands it to handleSet),
// whose RB restarts the box (set.cpp:1330-1331). A locked box refuses it either way.
void win_refused_with_apps_on() {
  CHECK(!appPath("/win"));
  for (bool owned : both)
    for (bool apps : both) CHECK(refused(fromHome("/win"), {owned, apps}));
  CHECK(refused(fromSetupAp("/win"), {true, true}));
  // The box's own workers still reach it.
  CHECK(!refused(fromLoopback("/win"), {true, true}));
}

// WLED answers any request whose path holds "win" with handleSet, through
// its fallback (wled_server.cpp:687, set.cpp:968-970), and that changes the
// lights or, with RB, restarts the box. Not on the setup network either:
// there an unowned box takes its Wi-Fi and nothing else.
void win_refused_on_the_setup_ap() {
  for (const char* url : {"/win", "/win&T=1", "/win&RB", "/win&A=128&FX=9", "/winx", "/xwin", "/json/win",
                          "/settings/win", "/presets.json/win"})
    for (bool owned : both)
      for (bool apps : both) {
        CHECK(refused(fromSetupAp(url), {owned, apps}));
        CHECK(refused(fromHome(url), {owned, apps}));
        // The box's own workers still reach it.
        CHECK(!refused(fromLoopback(url), {owned, apps}));
      }
  // WLED's Wi-Fi setup still works there, GET and POST alike (the guard sees
  // the path only), with the files its pages load.
  for (const char* url : {"/settings/wifi", "/settings/s.js", "/settings", "/json/networks", "/json/net", "/",
                          "/style.css", "/common.js", "/favicon.ico", "/generate_204", "/json/info"})
    CHECK(!refused(fromSetupAp(url), {false, false}));
}

bool admits(const std::string& body) {
  return admitState(reinterpret_cast<const std::uint8_t*>(body.data()), body.size());
}

bool guarded(Allow allow, const std::string& body) {
  StateGuard guard(allow);
  return guard.feed(body.data(), body.size()) && guard.complete();
}

// State changes from other apps (deserializeState, json.cpp:370-570):
// lighting only.
const char* const lighting[] = {
    R"({"on":true,"bri":128,"seg":[{"col":[[255,0,0]]}]})",
    R"({"on":true,"seg":[{"col":[[255,0,0]]}]})",
    R"({"ps":3})",
    R"({"udpn":{"nn":true}})",
    R"({"on":"t","transition":7,"tt":0,"nl":{"on":true,"dur":30},"playlist":{"ps":[1,2],"dur":[100,100]}})",
    R"({"seg":{"id":0,"fx":9,"sx":128}})",
    R"({"v":true})",
    R"({"np":true,"mainseg":1,"lor":0,"live":false})",
    // WLED reads rb at the root only (json.cpp:440). Under seg it is a
    // segment's key, which no segment reads, and every path under seg is
    // light.
    R"({"seg":[{"rb":true}]})",
    // Whitespace around the object, as ArduinoJson skips it.
    " \t\r\n{ \"on\" : true }\n "};

const char* const controller[] = {
    R"({"rb":true})",                       // json.cpp:440, restarts the box
    R"({"wifi":{"ap":true}})",              // json.cpp:558-562, opens the setup network
    R"({"rmcpal":0})",                      // json.cpp:549-553, deletes a palette file
    R"({"udpn":{"send":true}})",            // json.cpp:428-431, sync settings
    R"({"udpn":{"sgrp":255}})",
    R"({"udpn":{"nn":true,"send":true}})",
    R"({"psave":3})",                       // json.cpp:505-506, writes a preset file
    R"({"pdel":3})",                        // json.cpp:508-509, deletes one
    R"({"seg":[{"on":true}],"rb":true})",
    R"({"win":"&RB"})",                     // json.cpp:512, the HTTP API
    R"({"time":1767225600})",
    R"({"ledmap":1})",
    R"({"pin":"1234"})",
    R"({"debug":true})",
    R"({"mcoHold":{"until":1}})",
    R"({"on":true,"on":true,"rb":true})",
    R"({"r\u0062":true})",                  // an escaped name, read as rb
    R"([{"on":true}])",                     // not one object
    R"({"on":tr)",                          // cut short
    R"({"on":true)",
    R"({"on":true}{"rb":true})",            // ArduinoJson reads the first only
    R"({"on":true},)",
    R"({'on':true})",
    R"({on:true})",
    R"(true)",
    R"("on")",
    "",
    " ",
    " \t\r\n "};

void other_app_lighting_admitted_controller_refused() {
  for (const char* body : lighting) CHECK(admits(body));
  for (const char* body : controller) CHECK(!admits(body));
  // A NUL ends the body for ArduinoJson, so nothing may follow it.
  CHECK(!admits(std::string("{\"on\":true}\0{\"rb\":true}", 22)));
  CHECK(!admits(std::string("{\"on\":true}\0", 12)));
  CHECK(!admitState(nullptr, 0));
}

void state_from_loopback_admitted_whatever_the_body() {
  auto from = [](const std::string& body, bool loopback, bool apps) {
    return admitStateFrom(reinterpret_cast<const std::uint8_t*>(body.data()), body.size(), loopback, apps);
  };
  for (bool apps : both) {
    for (const char* body : lighting) CHECK(from(body, true, apps));
    for (const char* body : controller) CHECK(from(body, true, apps));
    CHECK(admitStateFrom(nullptr, 0, true, apps));
  }
  // Another device: the list while the apps are on, nothing while they are off.
  for (const char* body : lighting) {
    CHECK(from(body, false, true));
    CHECK(!from(body, false, false));
  }
  for (const char* body : controller) {
    CHECK(!from(body, false, true));
    CHECK(!from(body, false, false));
  }
}

// UDP and MQTT (udp.cpp:648-660, mqtt.cpp:115-124 at 54ad04bd) name no
// sender a box can believe, so their JSON gets the list and never the
// loopback pass, and WLED's HTTP API over them is refused, apps on or off.
void udp_and_mqtt_commands() {
  CHECK(!admitApi());
  auto unknown = [](const std::string& body, bool apps) {
    return admitStateFrom(reinterpret_cast<const std::uint8_t*>(body.data()), body.size(), false, apps);
  };
  for (const char* body : lighting) {
    CHECK(unknown(body, true));
    CHECK(!unknown(body, false));
  }
  for (const char* body : controller)
    for (bool apps : both) CHECK(!unknown(body, apps));
}

// The relay's list (Tunnel.h) is the one the app has always used away from
// home. Other apps get it without the preset file writes.
void relay_allow_list_unchanged() {
  const char* const relayKeys[] = {"on", "bri", "transition", "tt", "tb", "bs", "seg", "ps", "psave", "pdel",
                                   "playlist", "np", "nl", "mainseg", "n", "v", "o", "ib", "sb", "sc",
                                   "ql", "lor", "live"};
  for (const char* key : relayKeys) {
    const std::string body = std::string("{\"") + key + "\":1}";
    const std::string nested = std::string("{\"") + key + "\":{\"x\":[1,{\"y\":2}]}}";
    const bool preset = !std::strcmp(key, "psave") || !std::strcmp(key, "pdel");
    CHECK(guarded(Allow::Relay, body));
    CHECK(guarded(Allow::Relay, nested));
    CHECK(guarded(Allow::OtherApp, body) == !preset);
    CHECK(guarded(Allow::OtherApp, nested) == !preset);
    CHECK(admits(body) == !preset);
  }
  for (Allow allow : {Allow::Relay, Allow::OtherApp}) {
    CHECK(guarded(allow, R"({"udpn":{"nn":true}})"));
    CHECK(guarded(allow, R"({"udpn":1})"));
    CHECK(!guarded(allow, R"({"udpn":{"send":true}})"));
    CHECK(!guarded(allow, R"({"rb":true})"));
    CHECK(!guarded(allow, R"({"wifi":{"ap":true}})"));
    CHECK(!guarded(allow, R"({"rmcpal":0})"));
    CHECK(!guarded(allow, R"({"win":"&RB"})"));
    CHECK(!guarded(allow, R"({"pss":1})"));
    CHECK(!guarded(allow, R"({"psavex":1})"));
  }
  CHECK(guarded(Allow::Relay, R"({"psave":3,"n":"Evening","ib":true,"sb":true})"));
  CHECK(guarded(Allow::Relay, R"({"pdel":3})"));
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

// As in the original usermod, the other UDP ports close with the sync port. When the sync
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
  win_refused_with_apps_on();
  win_refused_on_the_setup_ap();
  other_app_lighting_admitted_controller_refused();
  state_from_loopback_admitted_whatever_the_body();
  relay_allow_list_unchanged();
  udp_and_mqtt_commands();
  close_other_ways_apps_off_clears_all();
  close_other_ways_apps_on_clears_only_ota_and_serial();
  close_other_ways_udp_ports_close_with_the_sync_port();
  lights_dropped_when_apps_off();
  discovery_reply_text();
  std::cout << "box_rules_test: 16 cases\n";
  return 0;
}
