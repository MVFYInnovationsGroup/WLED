// SPDX-License-Identifier: EUPL-1.2
// mco-test: staged
// Compiled by test_staged.py, never included in an ESP32 build.
// Use the pinned JSON parser and the actual staged playlist.cpp functions.
#include "ArduinoJson-v6.h"
#include <cassert>
#include <cstdio>
#include <map>
#include <string>

using byte = uint8_t;
#define F(x) x
#define MCO_UPDATE_BUILD "0123456789abcdef0123456789abcdef"
#define DEBUG_PRINTLN(x) do {} while (0)
#define constrain(x, low, high) ((x) < (low) ? (low) : ((x) > (high) ? (high) : (x)))
constexpr byte TOKI_TS_NTP = 150, CALL_MODE_NO_NOTIFY = 5;
constexpr byte JSON_LOCK_PRESET_LOAD = 9, PL_OPTION_RESTORE = 2, PL_OPTION_SHUFFLE = 1;
struct Toki {
  struct Time { uint32_t sec; uint16_t ms; };
  uint64_t now = 1800000000000ULL;
  bool synced = true;
  uint8_t getTimeSource() const { return synced ? TOKI_TS_NTP : 0; }
  Time getTime() const { return {uint32_t(now / 1000), uint16_t(now % 1000)}; }
} toki;

struct Strip {
  struct Segment {
    unsigned start, stop;
    uint8_t grouping = 1, spacing = 0, offset = 0, blendMode = 0;
    bool mirror = false;
    Segment(unsigned start, unsigned stop) : start(start), stop(stop) {}
    bool isActive() const { return stop > start; }
    unsigned length() const { return stop - start; }
  } segments[4] = {{0, 3}, {3, 7}, {7, 10}, {10, 14}};
  bool isMatrix = false;
  unsigned count = 1;
  unsigned getSegmentsNum() { return count; }
  Segment& getSegment(unsigned id) { assert(id < count); return segments[id]; }
  void setTransition(int ms) { assert(ms == 0); }
} strip;

struct JSONBufferGuard {
  explicit JSONBufferGuard(int) {}
  explicit operator bool() const { return true; }
};
unsigned long uptime = 3000;
uint64_t esp_timer_get_time() { return uint64_t(uptime) * 1000; }
unsigned long millis() { return uptime; }
int random(int i, int) { return i; }
int currentPlaylist = -1, currentPreset = 0, transitionDelay = 0, bri = 100;
bool jsonTransitionOnce = false, nightlightActive = false, realtimeMode = false;
bool doAdvancePlaylist = false, ntpEnabled = true;
bool ntpConnected = true, doReboot = false;
unsigned long ntpLastSyncTime = 100;
const std::string escapedMac = "aabbccdd0077";
unsigned updates = 0, queued = 0;
unsigned flashDelay = 0;
std::map<int, std::string> flash;
std::string applied;
StaticJsonDocument<16384> storage;
JsonDocument* pDoc = &storage;
const char* getPresetsFileName() { return "/test"; }
bool readObjectFromFileUsingId(const char*, int slot, JsonDocument* doc) {
  toki.now += flashDelay;
  return !deserializeJson(*doc, flash[slot]);
}
void deserializeState(JsonObject root, int mode, int) {
  assert(mode == CALL_MODE_NO_NOTIFY);
  assert(root["seg"][0]["i"].is<JsonArray>());
  applied.clear();
  serializeJson(root, applied);
  ++updates;
}
void stateUpdated(int mode) { assert(mode == CALL_MODE_NO_NOTIFY); }
void updateInterfaces(int mode) { assert(mode == CALL_MODE_NO_NOTIFY); }
void applyPresetFromPlaylist(int slot) { queued = slot; }

#include "playlist.cpp"

static const char* matrixFrame =
    R"({"n":"MM/ABCDEFGH/23456789012345678901","seg":[{"id":0,"bri":100,"i":[0,"FF00FF00"]}],"udpn":{"nn":true}})";

static void start(int id) {
  unloadPlaylist();
  assert(readObjectFromFileUsingId(nullptr, id, pDoc));
  assert(loadPlaylist((*pDoc)["playlist"], id) == id);
}

static void checkHold() {
  const auto now = toki.now;
  const auto before = updates;
  StaticJsonDocument<2048> doc;
  JsonObject root = doc.to<JsonObject>();
  JsonObject command = root.createNestedObject("mcoHold");
  command["n"] = mco_frame::responses().load();
  command["mac"] = escapedMac.c_str();
  command["plan"] = mco_frame::configuration();
  command["revision"] = mco_frame::settings().hold.version.load();
  command["slot"] = 38;
  command["tick"] = 0;
  assert(!mco_frame::requestHold(root));  // Unrelated preset.
  command["slot"] = 7;
  command["tick"] = 6;
  assert(!mco_frame::requestHold(root));  // Past the end of page two.
  command["tick"] = 2;
  assert(mco_frame::requestHold(root));
  assert(!mco_frame::requestHold(root));  // Stale revision.
  handlePlaylist();
  assert(currentPlaylist == 7 && currentPreset == 22 && updates == before + 1);
  toki.now += 12000;
  handlePlaylist();
  assert(currentPlaylist == 7 && currentPreset == 22 && updates == before + 1);
  StaticJsonDocument<2048> info;
  mco_frame::writeInfo(info.to<JsonObject>());
  JsonArray hold = info["mcoTrack"]["hold"];
  assert(hold[1] == 900 && hold[2] == 7 && hold[3] == 2);
  // Step manually through the page and jump back to the live UTC frame.
  command["revision"] = hold[0];
  command["tick"] = 0;
  assert(mco_frame::requestHold(root));
  handlePlaylist();
  assert(currentPreset == 23);
  command["revision"] = mco_frame::settings().hold.version.load();
  command["slot"] = 0;
  assert(mco_frame::requestHold(root));
  handlePlaylist();
  assert(currentPlaylist == 8 && currentPreset == 17 && updates == before + 3);
  // The phone can disappear during a hold. Monotonic timeout still rejoins.
  command["slot"] = 7;
  command["revision"] = mco_frame::settings().hold.version.load();
  assert(mco_frame::requestHold(root));
  handlePlaylist();
  assert(currentPreset == 23);
  uptime += 901000;
  toki.now = now + 100;
  handlePlaylist();
  assert(currentPreset == 18 && !mco_frame::settings().hold.remaining());
  command["revision"] = mco_frame::settings().hold.version.load();
  assert(mco_frame::requestHold(root));
  handlePlaylist();
  bri = 0;
  handlePlaylist();
  assert(!mco_frame::settings().hold.remaining() && !mco_frame::requestHold(root));
  bri = 100;
  handlePlaylist();
  assert(currentPreset == 18);
  mco_frame::recordResponse();
}

// Each installation may allocate different IDs for the same logical frames.
// Use both a full 4,096-step wall and a joined loop with a 300 ms final hold.
static void configurePages(int base, int image, bool joined) {
  std::string recipe = "1";
  const int last = joined ? 1 : 40;
  const std::string kind = joined ? "MC" : "MM";
  for (int p = 0; p <= last; ++p) {
    const int slot = base - p;
    const int length = p == last ? (joined ? 2 : 96) : 100;
    const int end = p == last ? base : slot - 1;
    std::string ids, durations, transitions;
    mco_frame::Fingerprint fp;
    for (int j = 0; j < length; ++j) {
      const int frame = image + ((p * 100 + j) % 3);
      const int ticks = joined && p == last && j == 1 ? 3 : 1;
      ids += (j ? "," : "") + std::to_string(frame);
      durations += (j ? "," : "") + std::to_string(ticks);
      transitions += j ? ",0" : "0";
      assert(fp.add(frame, ticks));
    }
    flash[slot] = R"({"n":")" + kind + R"(/ABCDEFGH/01234567890123456789","playlist":{"ps":[)" +
      ids + "],\"dur\":[" + durations + "],\"transition\":[" + transitions +
      "],\"r\":0,\"repeat\":1,\"end\":" + std::to_string(end) + "}}";
    char entry[40];
    snprintf(entry, sizeof(entry), ":%d,%u,%08x", slot, unsigned(fp.ticks), unsigned(fp.checksum));
    recipe += entry;
  }
  StaticJsonDocument<2048> doc;
  JsonObject config = doc.to<JsonObject>();
  config["mcoFrame"] = recipe.c_str();
  mco_frame::configure(config);
  assert(mco_frame::settings().plan.count == last + 1);
}

// Exercise WLED's own page allocation and rollover for a full wall timeline.
static void checkWall(int base, int image) {
  for (int j = 0; j < 3; ++j) flash[image + j] = matrixFrame;
  configurePages(base, image, false);
  start(base);
  const auto firstTick = (18000000000ULL / 4096) * 4096;
  for (int tick = 0; tick <= 4096; ++tick) {
    if (tick == 2198) start(base);  // one board rebooted at a different phase
    toki.now = (firstTick + tick) * 100 + (image % 10);
    uptime += 100;
    handlePlaylist();
    assert(currentPlaylist == base - (tick % 4096) / 100);
    assert(currentPreset - image == (tick % 4096) % 3);
    assert(playlistIndex == (tick % 4096) % 100);
    assert(!queued);
  }
  // Normal scheduling while the time source is stale, then directly back
  // to the right frame when a fresh response arrives.
  uptime += 21 * 60000;
  handlePlaylist();
  assert(queued == unsigned(image + 1));
  queued = 0;
  toki.now += 110220;
  mco_frame::recordResponse();
  handlePlaylist();
  assert(currentPlaylist == base - 11 && currentPreset == image + 1 && playlistIndex == 2);
  unloadPlaylist();
}

// Run the same UTC samples on two controllers. Each has different slots,
// section IDs and RGBW bytes. Only the two-section controller power cycles.
static void checkJoined(int base, int image, int last) {
  strip.count = last + 1;
  for (int j = 0; j < 3; ++j) {
    char frame[512];
    const int size = snprintf(frame, sizeof(frame),
        R"({"n":"MC/ABCDEFGH/23456789012345678901","seg":[)"
        R"({"id":0,"on":true,"bri":87,"rev":false,"col":[[1,2,3,4],[0,0,0,0],[0,0,0,0]],)"
        R"("i":[0,2,"00ff00ff","ff%02x00%02x"]},)"
        R"({"id":%d,"on":true,"bri":123,"rev":true,"col":[[5,6,7,8],[0,0,0,0],[0,0,0,0]],)"
        R"("cct":71,"i":["000000ff",1,4,"00%02x%02xff"]}],"udpn":{"nn":true}})",
        image, j, last, j, image);
    assert(size > 0 && unsigned(size) < sizeof(frame));
    flash[image + j] = frame;
  }
  configurePages(base, image, true);
  start(base);
  const auto epoch = (1800000000000ULL / 10400) * 10400;
  auto paint = [&](unsigned ms, int logical) {
    const auto before = updates;
    toki.now = epoch + ms;
    handlePlaylist();
    assert(currentPlaylist == base - logical / 100 && playlistIndex == logical % 100);
    assert(currentPreset == image + logical % 3 && queued == 0 && updates == before + 1);
    // One complete call preserving order, local cursors, colors, white,
    // temperature and direction, without touching unselected outputs.
    assert(applied == flash[currentPreset]);
  };
  auto unchanged = [&](unsigned ms) {
    const auto before = updates;
    toki.now = epoch + ms;
    handlePlaylist();
    assert(!queued && updates == before);
  };
  paint(0, 0);
  unchanged(99);
  paint(100, 1);
  paint(9800, 98);  // skip 96 missed frames
  flashDelay = 80;
  unchanged(9950);  // flash read crosses the page boundary
  flashDelay = 0;
  paint(10030, 100);
  paint(10100, 101);
  unchanged(10399);
  paint(10400, 0);
  if (last == 1) {
    // Reboot with saved first page and a cold clock. WLED may display
    // local steps until it gets a real NTP response.
    mco_frame::responseStamp().store(0);
    toki.synced = false;
    toki.now = 0;
    uptime = 4000;
    configurePages(base, image, true);
    start(base);
    const auto before = updates;
    handlePlaylist();
    assert(queued == unsigned(image) && updates == before);
    queued = 0;
    toki.synced = true;
    unchanged(20549);
    mco_frame::recordResponse();
  }
  paint(20550, 101);  // directly rejoin the other controller on page two
  bri = 0;
  unchanged(20560);
  bri = 100;
  paint(20570, 101);  // both sections must refreeze during the same hold
  paint(20800, 0);

  // An hour of virtual time on each installation. Independent polling
  // intervals, intermittent slow flash and missed calls must not accumulate
  // phase error. Check the final step against the 10.4 s schedule directly.
  const auto began = toki.now;
  const auto boot = uptime;
  auto nextSync = began;
  for (unsigned call = 1; toki.now - began < 3600000; ++call) {
    toki.now += 65 + (call * image % 90) + (call % 487 == 0 ? 1320 : 0);
    uptime = boot + (toki.now - began);
    if (toki.now >= nextSync) {
      mco_frame::recordResponse();
      nextSync += 600000;
    }
    flashDelay = call % 251 == 0 ? 117 : call % 6;
    const auto before = updates;
    handlePlaylist();
    // If the flash read missed a boundary, allow the next scheduler
    // pass to seek again, without advancing time or replaying old frames.
    flashDelay = 0;
    handlePlaylist();
    const int tick = (toki.now / 100) % 104;
    const int step = tick >= 101 ? 101 : tick;
    assert(!queued && updates <= before + 1);
    assert(currentPlaylist == base - step / 100 && playlistIndex == step % 100);
    assert(currentPreset == image + step % 3 && applied == flash[currentPreset]);
  }

  if (last == 3) {
    // Failure in a later section or page may never dispatch any of it.
    auto reject = [&](std::string corrupt) {
      start(base);
      paint(0, 0);
      flash[image + 1].swap(corrupt);
      unchanged(10000);
      assert(currentPlaylist == -1);
      flash[image + 1].swap(corrupt);
    };
    const std::string good = flash[image + 1];
    for (const auto& replacement : std::map<std::string, std::string>{
             {"1,4,", "2,4,"}, {"1,4,\"", "1,5,\""}, {"000000ff", "xx0000ff"},
             {"\"cct\":71", "\"fx\":71"}, {"\"rev\":true", "\"rev\":42"},
             {"[5,6,7,8]", "[5,6,7,256]"}, {"\"id\":3", "\"id\":0"}}) {
      auto bad = good;
      reject(bad.replace(bad.find(replacement.first), replacement.first.size(),
                         replacement.second));
    }
    auto otherTarget = good;
    reject(otherTarget.replace(good.find("\"id\":3"), 6, "\"id\":1"));
    reject(good.substr(0, good.find(",{\"id\":3")) + R"(],"udpn":{"nn":true}})");
    strip.segments[3].stop = 13;  // changed boot layout
    start(base);
    unchanged(0);
    assert(currentPlaylist == -1);
    strip.segments[3].stop = 14;
    strip.isMatrix = true;
    start(base);
    unchanged(0);
    assert(currentPlaylist == -1);
    strip.isMatrix = false;
  }
  unloadPlaylist();
}

int main() {
  const char* plan = "1:8,6,4f44a955:7,6,442ac782";
  StaticJsonDocument<4096> settings;
  JsonObject obj = settings.to<JsonObject>();
  obj["mcoFrame"] = plan;
  mco_frame::configure(obj);
  obj["mcoFrame"] = "1:invalid";
  mco_frame::configure(obj);
  obj.clear();
  mco_frame::configure(obj);
  assert(!strcmp(mco_frame::configuration(), plan));
  toki.synced = false;
  mco_frame::writeInfo(obj);
  assert(obj["mcoBuild"] == MCO_UPDATE_BUILD);
  assert(obj["mcoFrame"] == 1 && obj["mcoJoined"] == 1 && !obj.containsKey("mcoUtc"));
  toki.synced = true;
  // An advertised NTP source alone is insufficient. DNS retries also
  // rewrite WLED's normal last-sync time. Only a response refreshes ours.
  assert(!mco_frame::synced());
  mco_frame::recordResponse();
  assert(mco_frame::synced());
  uptime += 21UL * 60000;
  assert(!mco_frame::synced() && mco_frame::recentResponse(14 * 3600));
  uptime += 14UL * 3600000;
  assert(!mco_frame::recentResponse(14 * 3600));
  mco_frame::recordResponse();
  mco_frame::writeInfo(obj);
  assert(obj["mcoJoined"] == 1);
  assert(obj["mcoFrame"] == 2 && obj["mcoUtc"][0] == 1800000000 && obj["mcoUtc"][1] == 0);

  flash[8] = R"({"n":"MM/ABCDEFGH/01234567890123456789","playlist":{"ps":[17,18,19],"dur":[1,3,2],"transition":[0,0,0],"r":0,"repeat":1,"end":7}})";
  flash[7] = R"({"n":"MM/ABCDEFGH/12345678901234567890","playlist":{"ps":[23,22],"dur":[2,4],"transition":[0,0],"r":0,"repeat":1,"end":8}})";
  for (const int slot : {17,18,19,22,23}) flash[slot] = matrixFrame;
  start(8);
  handlePlaylist();
  assert(currentPreset == 17 && updates == 1 && queued == 0);
  obj.clear();
  mco_frame::writeInfo(obj);
  JsonArray frame = obj["mcoTrack"]["frame"];
  assert(frame.size() == 3 && frame[0] == 8 && frame[1] == 0 && frame[2] == 17);
  assert(obj["mcoTrack"]["wait"] == 0);
  const auto responseCount = obj["mcoTrack"]["n"].as<uint32_t>();
  obj.clear();
  JsonObject query = obj.createNestedObject("mcoRefresh");
  query["n"] = responseCount;
  query["mac"] = "aabbccdd0077";
  query["plan"] = "unrelated";
  assert(!mco_frame::requestRefresh(obj));
  query["plan"] = plan;
  query["mac"] = "aabbccdd0088";
  assert(!mco_frame::requestRefresh(obj));
  query["mac"] = "aabbccdd0077";
  query["n"] = responseCount - 1;
  assert(!mco_frame::requestRefresh(obj));
  query["n"] = responseCount;
  obj["on"] = true;
  assert(!mco_frame::requestRefresh(obj));
  obj.remove("on");
  bri = 0;
  assert(!mco_frame::requestRefresh(obj));
  bri = 100;
  assert(mco_frame::requestRefresh(obj));
  assert(ntpLastSyncTime == 100);
  handlePlaylist();
  assert(millis() - ntpLastSyncTime > 600000 && mco_frame::cooldown() == 60);
  assert(!mco_frame::requestRefresh(obj));
  assert(currentPreset == 17 && updates == 1 && queued == 0);
  assert(mco_frame::responses().load() == responseCount);
  mco_frame::recordResponse();
  assert(mco_frame::responses().load() == responseCount + 1);
  uptime += 61000;
  assert(!mco_frame::cooldown());
  assert(!mco_frame::requestRefresh(obj)); // Superseded sample.
  obj.clear();
  toki.now += 99;
  handlePlaylist();
  assert(updates == 1);
  toki.now += 1;
  handlePlaylist();
  assert(currentPreset == 18 && updates == 2);
  toki.now += 744;  // skip past several frames, directly onto page two
  handlePlaylist();
  assert(currentPlaylist == 7 && currentPreset == 22 && updates == 3);
  start(8);         // e.g. booting into the first page
  handlePlaylist();
  assert(currentPlaylist == 7 && currentPreset == 22 && updates == 4);
  bri = 0;
  toki.now += 500;
  handlePlaylist();
  assert(updates == 4 && queued == 0 && bri == 0);
  bri = 100;
  handlePlaylist();
  assert(currentPlaylist == 8 && currentPreset == 18 && updates == 5);
  unloadPlaylist();  // unrelated manual command
  toki.now += 1150;
  handlePlaylist();
  assert(currentPlaylist == -1 && updates == 5);
  start(8);
  const auto original = flash[7];
  flash[7] = R"({"on":true})";
  toki.now = 1800000000600ULL;
  handlePlaylist();
  assert(currentPlaylist == -1 && queued == 0 && updates == 5);
  flash[7] = original;
  start(8);
  toki.now = 1800000000000ULL;
  flash[17] = R"({"win":"anything"})";
  handlePlaylist();
  assert(currentPlaylist == -1 && updates == 5);
  flash[17] = flash[18];
  start(8);
  handlePlaylist();
  assert(currentPreset == 17 && updates == 6);
  bri = 0;
  handlePlaylist();
  bri = 100;
  handlePlaylist();  // power-up unfreezes a segment even within one hold
  assert(currentPreset == 17 && updates == 7);
  toki.now += 100;
  flashDelay = 110;
  handlePlaylist();  // the requested frame is still due after a slow read
  assert(currentPreset == 18 && updates == 8);
  toki.now += 280;
  handlePlaylist();  // this read crosses into the next frame, skip it
  assert(currentPreset == 18 && updates == 8);
  mco_frame::writeInfo(obj);
  assert(obj["mcoTrack"]["frame"][2] == 18);
  flashDelay = 0;
  handlePlaylist();
  assert(currentPreset == 23 && updates == 9);
  obj.clear();
  mco_frame::writeInfo(obj);
  assert(obj["mcoTrack"]["frame"][0] == 7 && obj["mcoTrack"]["frame"][2] == 23);
  obj["mcoFrame"] = "";
  mco_frame::configure(obj);
  assert(!*mco_frame::configuration());
  start(8);
  ++uptime;
  handlePlaylist();
  assert(queued == 17 && updates == 9);  // normal WLED scheduling
  queued = 0;
  // Adopt an already running single-section linear loop at the very
  // same step. Its legacy short pixel command is still supported.
  for (int id : {7, 8, 17, 18, 19, 22, 23}) flash[id].replace(flash[id].find("MM/"), 2, "MC");
  obj["mcoFrame"] = plan;
  mco_frame::configure(obj);
  toki.now = 1800000000000ULL;
  handlePlaylist();
  assert(!queued && currentPreset == 17 && updates == 10 && applied == flash[17]);
  checkHold();
  unloadPlaylist();
  checkWall(200, 50);
  checkWall(249, 79);
  checkJoined(230, 92, 1);
  checkJoined(213, 65, 3);
  // The configured plan (above) is a group: ask for the time often.
  assert(mco_frame::grouped() && mco_frame::ntpInterval(false, 42000) == 600);
  obj["mcoFrame"] = "";
  mco_frame::configure(obj);
  assert(!mco_frame::grouped() && mco_frame::ntpInterval(false, 42000) == 42000);
  assert(mco_frame::ntpInterval(true, 42000) == 600);
  puts("Staged WLED clock checks passed");
}
