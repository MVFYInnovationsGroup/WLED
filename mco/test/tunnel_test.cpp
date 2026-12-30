// SPDX-License-Identifier: EUPL-1.2
// Host checks for the controller's own limits on away-from-home requests.
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "Tunnel.h"
#include "Claim.h"

using namespace mco_power;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

static const std::string id(32, 'a'), until = "1800000009000";
static bool parses(const std::string& tail, Tunnel& t) {
  const auto line = id + " " + tail + " " + until;
  return parseTunnel(line.data(), line.size(), t);
}

// A scripted byte stream on both sides, one to several bytes at a time.
struct Relay {
  std::string body, out;
  size_t at = 0, step = 7;
  bool bodyFails = false, announced = false;
  unsigned status = 0;
  std::string stream;
  bool fetchBody(const Tunnel& c) {
    CHECK(!announced);
    announced = true;
    stream = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(c.length) + "\r\n\r\n" + body;
    return !bodyFails;
  }
  bool startReply(const Tunnel&, unsigned s) { CHECK(!status); status = s; return true; }
  int read(char* to, size_t size) {
    size_t n = std::min({size, step, stream.size() - at});
    memcpy(to, stream.data() + at, n);
    at += n;
    return int(n);
  }
  bool write(const char* from, size_t size) { out.append(from, size); return true; }
  bool piece(const char* data, size_t size) { return writeChunk(*this, data, size); }
  bool finish() { return writeLastChunk(*this); }
  std::string reply() {
    std::string copy = out;
    Chunks chunks;
    size_t n;
    CHECK(chunks.feed(copy.data(), copy.size(), n) && chunks.done());
    return copy.substr(0, n);
  }
};
struct Board {
  std::vector<std::string> answers;
  std::vector<std::string> asked;
  size_t at = 0, step = 5;
  bool connected = false, down = false;
  bool open() { if (down) return false; asked.push_back(""); at = 0; return connected = true; }
  void close() { connected = false; }
  int read(char* to, size_t size) {
    CHECK(connected);
    const auto& from = answers.at(asked.size() - 1);
    size_t n = std::min({size, step, from.size() - at});
    memcpy(to, from.data() + at, n);
    at += n;
    return int(n);
  }
  bool write(const char* from, size_t size) {
    CHECK(connected);
    asked.back().append(from, size);
    return true;
  }
  // WLED acts only on a complete body.
  bool delivered(const std::string& body) const {
    return !asked.empty() && asked.back().size() >= body.size() + 4 &&
        asked.back().compare(asked.back().size() - body.size() - 4, 4, "\r\n\r\n") == 0 &&
        asked.back().compare(asked.back().size() - body.size(), body.size(), body) == 0;
  }
};
static std::string http(const std::string& body, const char* status = "200 OK") {
  return std::string("HTTP/1.1 ") + status + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

static bool state(const std::string& body) {
  bool all = false;
  for (size_t step : {size_t(1), size_t(3), size_t(4096)}) {
    StateGuard guard(Allow::Relay);
    bool ok = true;
    for (size_t i = 0; ok && i < body.size(); i += step)
      ok = guard.feed(body.data() + i, std::min(step, body.size() - i));
    ok = ok && guard.complete();
    if (step == 1) all = ok;
    CHECK(all == ok); // never depends on how the bytes arrive
  }
  return all;
}

static const std::string live =
    R"({"rev":[1,0],"id":{"mdns":"wled-a1"},"nw":{"ins":[{"ssid":"Home \"5G\"","pskl":9,"ip":[0,0,0,0]}],)"
    R"("linked_remote":["a1b2c3d4e5f6",""],"espnow":false},"ap":{"ssid":"WLED-AP","chan":1},)"
    R"("hw":{"led":{"total":60,"maxpwr":850,"rgbwm":255,"fps":42,"ins":[{"start":0,"len":60,"pin":[2]}]},)"
    R"("com":[{"start":0,"len":10,"order":1}]},"light":{"gc":{"bri":1,"col":2.2,"val":2.2}},)"
    R"("if":{"mqtt":{"broker":"mq.example","user":"me"},"ntp":{"en":true,"host":"pool.ntp.org"}},)"
    R"("timers":{"cntdwn":{},"ins":[{"en":1,"hour":20}]}})";

static std::string settings(const std::string& timers = R"({"ins":[{"en":1,"hour":7,"macro":3}]})",
    const std::string& remote = R"(["a1b2c3d4e5f6",""])", const std::string& com = R"([{"start":0,"len":10,"order":1}])",
    const std::string& rgbwm = "255", const std::string& fps = "42", const std::string& gc = R"({"bri":1,"col":2.2})") {
  return R"({"nw":{"linked_remote":)" + remote + R"(},"hw":{"com":)" + com + R"(,"led":{"rgbwm":)" + rgbwm +
      R"(,"fps":)" + fps + R"(}},"light":{"gc":)" + gc + R"(},"timers":)" + timers + "}";
}

static bool config(const std::string& body, const std::string& current = live) {
  ConfigGuard guard;
  for (char c : current) if (!guard.learn(&c, 1)) return false;
  if (!guard.ready()) return false;
  for (char c : body) if (!guard.feed(&c, 1)) return false;
  return guard.complete();
}

static unsigned run(const std::string& line, Relay& relay, Board& board, bool expected = true) {
  Tunnel t;
  CHECK(parses(line, t));
  static TunnelBuffers buffers;
  CHECK(serveTunnel(t, relay, board, buffers) == expected);

  CHECK(!expected || !board.connected);
  return relay.status;
}

int main() {
  Tunnel t;
  // Requests: exactly the allowed routes, verbs and lengths.
  for (const char* path : {"/json/info", "/json/state", "/json/si", "/json/cfg", "/json/eff", "/json/pal",
       "/json/fxdata", "/json/live", "/presets.json", "/cfg.json", "/settings/ui", "/json/palx?page=0",
       "/json/palx?page=99"}) CHECK(parses(std::string("TGET ") + path + " 0", t) && !t.write);
  for (const char* path : {"/update", "/upload", "/settings/wifi", "/settings/leds", "/json/net", "/reset",
       "/json", "/wsec.json", "/win", "/edit", "/json/palx?page=100", "/json/palx?page=01", "/json/info/"})
    CHECK(!parses(std::string("TGET ") + path + " 0", t));
  CHECK(parses("TPOST /json/state 2", t) && t.write && t.length == 2 && !t.config());
  CHECK(parses("TPOST /json/cfg 16384", t) && t.config());
  for (const char* bad : {"TPOST /json/cfg 16385", "TPOST /json/state 1", "TPOST /presets.json 9", "TPOST /cfg.json 9",
       "TGET /json/info 1", "TPUT /json/state 9", "TGET  /json/info 0", "TPOST /json/state 09", "TGET /json/info"})
    CHECK(!parses(bad, t));
  Command legacy;
  const auto line = id + " TGET /json/info 0 " + until;
  CHECK(!parse(line.data(), line.size(), legacy));
  const auto check = id + " CHECK " + until;
  CHECK(!parseTunnel(check.data(), check.size(), t));

  // Freshness and replay.
  TunnelGate gate;
  CHECK(parses("TGET /json/info 0", t));
  CHECK(!gate.accept(t, 0) && !gate.accept(t, t.until) && !gate.accept(t, t.until - 12001));
  CHECK(gate.accept(t, t.until - 9000) && !gate.accept(t, t.until - 9000));

  // Everything the app sends for lights, scenes and saved programs.
  for (const char* ok : {
      R"({"on":true,"udpn":{"nn":true}})",
      R"({"on":true,"bri":128,"tt":7,"seg":[{"id":0,"start":0,"stop":60,"fx":118,"col":[[1,2,3,4],[],[0,0,0]],"n":"Roof \"A\" \\"}],"udpn":{"nn":true}})",
      R"({"psave":12,"n":"rb","o":true,"on":true,"seg":[{"id":0,"frz":false,"i":["ff0000"]}]})",
      R"({"playlist":{"ps":[1,2],"dur":[100,100],"transition":[7,7],"repeat":0,"end":0}})",
      R"({"nl":{"on":true,"dur":30,"mode":1,"tbri":0}})", R"({"pdel":3})", R"({"ps":-1})", "{}", " { } "}) CHECK(state(ok));
  // Restart, HTTP API, setup network, PIN, files, clock and sync settings.
  for (const char* bad : {R"({"rb":true})", R"({"on":true,"rb":true})", R"({"win":"RB"})", R"({"psave":3,"win":"T=0&RB"})",
      R"({"wifi":{"ap":true}})", R"({"pin":"1234"})", R"({"rmcpal":1})", R"({"ledmap":2})", R"({"time":1800000000})",
      R"({"udpn":{"send":true}})", R"({"udpn":[{"sgrp":1}]})", R"({"rSeg":true})", R"({"mcoHold":{}})",
      R"({"mcoCloud":{"label":"x","phone":"y"}})", R"({"psave":1,"mcoCloud":{}})",
      // The same names, spelled for a more forgiving parser.
      R"({"\u0072b":true})", R"({"r\b":true})", "{'rb':true}", "{rb:true}", "{\"on\":true,rb:true}",
      R"({"on":true}{"rb":true})", R"({"on":true} x)", R"([{"rb":true}])", R"(["on"])", "true", "\"on\"", "",
      "{", R"({"on":true)", R"({"on"})", R"({"on":})", R"({"on":true,})", R"({,"on":true})", R"({"on" true})",
      R"({"seg":[1 2]})", R"({"seg":[}]})", R"({"seg":[1,2})", "{/*c*/\"on\":true}", "{\"on\":true,//\n\"rb\":true}",
      R"({"seg":[[[[[[[[[[[[1]]]]]]]]]]]]})"}) { if (state(bad)) std::cerr << bad << "\n"; CHECK(!state(bad)); }
  CHECK(!state(std::string("{\"on\":true,\0\"rb\":1}", 20)));
  CHECK(!state("{\"n\":\"a\nb\"}"));

  // Schedules pass only with this controller's own protected settings.
  CHECK(config(settings()));
  CHECK(config(settings(R"({"ins":[]})")));
  CHECK(!config(settings(R"({"ins":[]})", R"(["a1b2c3d4e5f6"])")));
  CHECK(!config(settings(R"({"ins":[]})", R"(["ffb2c3d4e5f6",""])")));
  const std::string remote = R"(["a1b2c3d4e5f6",""])", com = R"([{"start":0,"len":10,"order":1}])";
  CHECK(!config(settings(R"({"ins":[]})", remote, R"([{"start":0,"len":10,"order":2}])")));
  CHECK(!config(settings(R"({"ins":[]})", remote, "[]")));
  CHECK(!config(settings(R"({"ins":[]})", remote, com, "0")));
  CHECK(!config(settings(R"({"ins":[]})", remote, com, "2")));
  CHECK(!config(settings(R"({"ins":[]})", remote, com, "2555")));
  CHECK(!config(settings(R"({"ins":[]})", remote, com, "255", "0")));
  CHECK(!config(settings(R"({"ins":[]})", remote, com, "255", "42", R"({"bri":1,"col":1})")));
  CHECK(!config(settings(R"({"ins":[]})", remote, com, "255", "42", R"({"bri":1,"col":2.2,"val":1})")));
  CHECK(!config(settings(R"({"ins":[],"cntdwn":{"macro":1}})")));
  CHECK(!config(settings("5")));
  CHECK(!config(settings("[]")));
  // A missing protected field would reset it. A repeated one could replace it.
  CHECK(!config(R"({"timers":{"ins":[]}})"));
  CHECK(!config(R"({"timers":{"ins":[]},"nw":{},"hw":{"led":{}},"light":{"gc":{}}})"));
  auto extended = [](const std::string& extra) { auto s = settings(); s.pop_back(); return s + extra + "}"; };
  for (const char* extra : {R"(,"hw":{"led":{"fps":1}})", R"(,"hw":{"led":{"ins":[{"pin":[4]}]}})", R"(,"hw":{"led":{"maxpwr":9999}})",
      R"(,"nw":{"ins":[{"ssid":"x","psk":"y"}]})", R"(,"ap":{"ssid":"x"})", R"(,"ota":{"lock":false})", R"(,"rb":true)",
      R"(,"hw":5)", R"(,"hw":null)", R"(,"nw":[])", R"(,"light":{"gc":"x"})", R"(,"def":{"ps":1})", R"(,"id":{"name":"x"})",
      R"(,"if":{"ntp":{"en":false}})", R"(,"um":{})"}) { if (config(extended(extra))) std::cerr << extra << "\n"; CHECK(!config(extended(extra))); }
  // Older builds without remotes keep them absent.
  auto plain = live;
  plain.replace(plain.find(R"("linked_remote":["a1b2c3d4e5f6",""],)"), 36, "");
  CHECK(!config(settings(), plain));
  auto bare = settings();
  bare.replace(0, bare.find("\"hw\""), "{");
  CHECK(config(bare, plain) && !config(bare));

  // A normal read, in small pieces, chunked or sized.
  { Relay r; Board b; b.answers = {http("[\"Solid\"]")};
    CHECK(run("TGET /json/eff 0", r, b) == 200 && r.reply() == "[\"Solid\"]");
    CHECK(b.asked[0].rfind("GET /json/eff HTTP/1.1\r\n", 0) == 0); }
  { Relay r; Board b; b.answers = {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n[\"a\"\r\n00A;x=1\r\n,\"\xc2\xb0 deg\"]\r\n0\r\n\r\n"};
    CHECK(run("TGET /json/fxdata 0", r, b) == 200 && r.reply() == "[\"a\",\"\xc2\xb0 deg\"]"); }
  // Private text never leaves, sizes do not change, the rest is intact.
  { Relay r; Board b; b.answers = {http(live)};
    CHECK(run("TGET /json/cfg 0", r, b) == 200);
    const auto got = r.reply();
    CHECK(got.size() == live.size());
    for (const char* secret : {"Home", "5G", "WLED-AP", "mq.example", "\"me\""}) CHECK(got.find(secret) == std::string::npos);
    for (const char* kept : {"a1b2c3d4e5f6", "pool.ntp.org", "\"rgbwm\":255", "\"pskl\":9"}) CHECK(got.find(kept) != std::string::npos); }
  { Relay r; Board b; b.answers = {http(R"({"info":{"mac":"aa","wifi":{"bssid":"00:11","signal":80}}})")};
    CHECK(run("TGET /json/si 0", r, b) == 200 && r.reply() == R"({"info":{"mac":"aa","wifi":{"bssid":"*****","signal":80}}})"); }
  // Locked settings and errors carry their status but no page.
  { Relay r; Board b; b.answers = {http("<html>secret</html>", "401 Unauthorized")};
    CHECK(run("TGET /settings/ui 0", r, b) == 401 && r.reply().empty()); }
  { Relay r; Board b; b.down = true; CHECK(run("TGET /json/info 0", r, b) == 502 && r.reply().empty()); }
  // A cut-off reading is dropped, not presented as complete.
  { Relay r; Board b; b.answers = {"HTTP/1.1 200 OK\r\nContent-Length: 90\r\n\r\n{\"a\":1}"};
    run("TGET /presets.json 0", r, b, false); }
  { Relay r; Board b; b.answers = {http("{\"a\":1")}; run("TGET /json/info 0", r, b, false); }

  const auto post = [](const std::string& path, const std::string& body) {
    return "TPOST " + path + " " + std::to_string(body.size()); };
  { Relay r; Board b; r.body = R"({"on":true,"bri":9})"; b.answers = {http("{\"success\":true}")};
    CHECK(run(post("/json/state", r.body), r, b) == 200 && b.delivered(r.body) && r.reply() == "{\"success\":true}"); }
  { Relay r; Board b; r.body = R"({"on":true,"rb":true})"; b.answers = {""};
    CHECK(run(post("/json/state", r.body), r, b) == 451 && !b.delivered(r.body) && r.at == r.stream.size()); }
  // An unfinished document never reaches WLED whole, whatever its size.
  { Relay r; Board b; r.step = 4096; r.body = "{\"seg\":[" + std::string(3000, ' ') + "]"; b.answers = {""};
    CHECK(run(post("/json/state", r.body), r, b) == 451);
    CHECK(b.asked[0].size() < r.body.size()); }
  { Relay r; Board b; r.body = settings(); b.answers = {http(live), http("{\"success\":true}")};
    CHECK(run(post("/json/cfg", r.body), r, b) == 200 && b.asked.size() == 2 && b.delivered(r.body)); }
  { Relay r; Board b; r.body = extended(R"(,"ap":{"ssid":"x"})"); b.answers = {http(live), ""};
    CHECK(run(post("/json/cfg", r.body), r, b) == 451 && !b.delivered(r.body)); }
  { Relay r; Board b; r.body = settings(); b.answers = {http("", "503 Busy")};
    CHECK(run(post("/json/cfg", r.body), r, b) == 502 && b.asked.size() == 1 && !r.announced); }
  { Relay r; Board b; r.body = "{\"on\""; b.answers = {""}; // relay closes early
    run("TPOST /json/state 40", r, b, false); CHECK(!b.connected); }
  // Registering: exact inputs, one body, and every answer has a meaning.
  { Claim c;
    const std::string sig(86, 'a'), hash(64, 'f');
    CHECK(c.set(sig.c_str(), hash.c_str()));
    for (const auto& bad : {std::string(85, 'a'), std::string(87, 'a'), std::string(85, 'a') + "\"", std::string()})
      CHECK(!c.set(bad.c_str(), hash.c_str()));
    for (const auto& bad : {std::string(63, 'f'), std::string(64, 'F'), std::string(63, 'f') + "\\"}) CHECK(!c.set(sig.c_str(), bad.c_str()));
    CHECK(!c.set(nullptr, hash.c_str()) && !c.set(sig.c_str(), nullptr));
    char out[640];
    const int n = c.request(out, sizeof(out), "aabbccddeeff", "cloud.example.com", 443, std::string(43, 't').c_str());
    CHECK(n > 0 && !c.request(out, 200, "aabbccddeeff", "h.example", 443, "t"));
    c.request(out, sizeof(out), "aabbccddeeff", "cloud.example.com", 443, std::string(43, 't').c_str());
    const std::string text(out, size_t(n));
    const auto body = text.substr(text.find("\r\n\r\n") + 4);
    CHECK(text.find("Content-Length: " + std::to_string(body.size()) + "\r\n") != std::string::npos);
    CHECK(body == "{\"label\":\"" + sig + "\",\"phone\":\"" + hash + "\"}");
    CHECK(claimResult(200) == ClaimState::Done && claimResult(401) == ClaimState::BadLabel &&
          claimResult(409) == ClaimState::Owned && claimResult(507) == ClaimState::Full && claimResult(302) == ClaimState::Failed);
    uint8_t bytes[32]; char token[44];
    for (int i = 0; i < 32; ++i) bytes[i] = uint8_t(i * 8 + 3);
    tokenText(bytes, token);
    CHECK(std::string(token) == "AwsTGyMrMztDS1NbY2tze4OLk5ujq7O7w8vT2-Pr8_s" && tokenValid(token));
    CHECK(!tokenValid("") && !tokenValid(std::string(43, '+').c_str())); }
  std::cout << "Tunnel limits verified.\n";
}
