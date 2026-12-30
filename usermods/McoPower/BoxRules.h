// SPDX-License-Identifier: EUPL-1.2
#pragma once
// How a locked box closes WLED's other ways in (ADR 0026): which web requests
// its guard refuses, which network switches it turns off, whether pixels from
// E1.31, Art-Net and DDP get through, which state changes other apps may send,
// and what it tells an app that looks for it. Portable, so the host tests run
// this exact code; BoxLock.h only copies WLED's state in and out. References
// are to WLED 54ad04bd.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "Tunnel.h"

namespace mco_power::rules {

// A request as the guard sees it, before any handler of WLED's does.
struct WebAsk {
  const char* url;  // the path, without the query
  bool loopback;    // from 127.0.0.1: this box's own workers, after they checked the phone
  bool viaSetupAp;  // to this box's own setup network, while it is up
};

struct BoxView {
  bool owned;  // a phone is on the list
  bool apps;   // the owner let other apps in
};

// The paths other apps use to control the lights. What they send there is
// admitState's to check. Not /win: WLED's HTTP API (wled_server.cpp:687,
// set.cpp:968) restarts the box with RB (set.cpp:1330-1331), and its
// commands cannot be read as light only.
inline bool appPath(const char* url) {
  static constexpr const char* paths[] = {"/json",      "/json/state", "/json/si",   "/json/info", "/json/eff",
                                          "/json/pal",  "/json/fxdata", "/json/palx", "/json/live", "/json/nodes",
                                          "/presets.json", "/ws"};
  for (const char* path : paths)
    if (!std::strcmp(url, path)) return true;
  return false;
}

// WLED's update pages (wled_server.cpp:511-615), in any case, as
// strncasecmp(url, "/update", 7) matches them.
inline bool firmwarePath(const char* url) {
  constexpr char prefix[] = "/update";
  for (std::size_t i = 0; i + 1 < sizeof(prefix); ++i) {
    const char c = url[i];
    if ((c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c) != prefix[i]) return false;
  }
  return true;
}

// The paths WLED's HTTP API takes: its fallback hands every path it has no
// route for to handleSet (wled_server.cpp:687), which acts on any that holds
// "win" (set.cpp:968-970): the lights, and RB, which restarts the box.
inline bool winPath(const char* url) { return std::strstr(url, "win") != nullptr; }

inline bool refused(const WebAsk& ask, const BoxView& box) {
  // Updates have to be signed, so nobody uses WLED's own page.
  if (firmwarePath(ask.url)) return true;
  if (ask.loopback) return false;
  // A box nobody owns yet gets its Wi-Fi over its own setup network. There
  // the lights and WLED's HTTP API are refused; the rest of WLED's setup
  // pages are not. /reset (wled_server.cpp:423), the settings POSTs, /upload
  // and /edit pass, and a restart of a box nobody owns is no worse than
  // pulling its plug.
  if (!box.owned && ask.viaSetupAp) return winPath(ask.url);
  return !(box.apps && appPath(ask.url));
}

// WLED's switches for its other ways in. Each is true while that way is open.
struct OtherWays {
  bool arduinoOta;  // aOtaEnabled (wled.cpp:135,941)
  bool serialRx;    // serialCanRX (wled_serial.cpp:75)
  bool udp;         // udpConnected: sync, live pixels and the JSON API over UDP (udp.cpp:488)
  bool udpRgb;      // udpRgbConnected
  bool udp2;        // udp2Connected
  bool espNow;      // enableESPNow
  bool mqtt;        // mqttEnabled
  bool alexa;       // alexaEnabled
  bool hue;         // huePollingEnabled
};

// Only ever turns a way off. WLED opens them again after a reconnect or a
// settings change, so this runs on every pass.
inline void closeOtherWays(OtherWays& ways, bool apps) {
  ways.arduinoOta = false;
  ways.serialRx = false;
  if (apps) return;
  // The other UDP ports close with the sync port. While it is closed WLED
  // reads none of them (udp.cpp:488).
  if (ways.udp) ways.udp = ways.udpRgb = ways.udp2 = false;
  ways.espNow = false;
  ways.mqtt = false;
  ways.alexa = false;
  ways.hue = false;
}

// A state change another device sends to /json, /json/state or /ws while
// the apps are on, read before WLED parses it (mco_hooks.h). It passes as
// one whole JSON object on the relay's list without the preset file writes
// (Tunnel.h, StateGuard). ArduinoJson reads only the first value, and the
// HTTP body only up to a NUL, so nothing but whitespace may follow it.
inline bool admitState(const std::uint8_t* data, std::size_t size) {
  if (!data) return false;
  StateGuard guard(Allow::OtherApp);
  return guard.feed(reinterpret_cast<const char*>(data), size) && guard.complete();
}

// The box's own workers reach WLED over loopback, after they checked the
// phone, so whatever they send passes. Another device's change passes the
// list while the owner lets other apps in, and nothing while they are off.
// UDP and MQTT never count as loopback (mco_hooks.h, mcoUnknownSender).
inline bool admitStateFrom(const std::uint8_t* data, std::size_t size, bool loopback, bool apps) {
  return loopback || (apps && admitState(data, size));
}

// WLED's HTTP API over UDP and MQTT (udp.cpp:648-656, mqtt.cpp:115-124).
// Its commands include RB, which restarts the box (set.cpp:1330-1331), and
// cannot be read as light only, so a locked box takes none of them, apps on
// or off. Over HTTP the guard already refuses /win (appPath).
inline bool admitApi() { return false; }

// Pixels from E1.31, Art-Net and DDP. DDP has no switch of its own
// (e131.cpp:32-84), so the box drops them all while the apps are off.
inline bool admitLights(bool apps) { return apps; }

// Enough for the app to find the box and ask for its label. Returns what
// snprintf returns: the length of the whole reply, which is cut short when
// `size` is too small. With a 12-character MAC, 96 bytes always hold it.
inline int discoveryReply(char* out, std::size_t size, const char* mac, unsigned port, bool owned) {
  return std::snprintf(out, size, "{\"brand\":\"MCO\",\"mac\":\"%s\",\"mcoBox\":1,\"port\":%u,\"owned\":%s}", mac, port,
                       owned ? "true" : "false");
}

}  // namespace mco_power::rules
