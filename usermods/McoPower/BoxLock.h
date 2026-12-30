// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The locked box on the device (ADR 0026): its key and phone list in NVS,
// the encrypted port, and refusal of every other way in. Included by
// McoPower.cpp in builds with MCO_SECURE. References are to WLED 54ad04bd.
#include <atomic>
#include <new>
#include <esp_image_format.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_system.h>
#include <Update.h>
#include <nvs.h>
#include "BoxRules.h"
#include "NoiseCrypto.h"
#include "OtherSlot.h"
#include "RemoteBox.h"
#include "SecureServer.h"
#include "SecurityFloor.h"
#include "UpdatePause.h"
#include "mco_hooks.h"

namespace {
namespace rules = mco_power::rules;

std::atomic<bool> boxOwned{true};   // assume the strict case until known
std::atomic<bool> boxApps{false};
// Set when the apps go off, so WLED's loop closes the sockets they opened.
std::atomic<bool> boxAppsClosed{false};
char boxPublic[65]{};               // written once, before boxState is ready
char boxImage[65]{};                // the running firmware, for the same moment
std::atomic<uint8_t> boxState{0};   // 0 starting, 1 ready, 2 storage damaged

struct BoxStore {
  static constexpr char space[] = "mco_box";
  static bool read(const char* name, void* to, size_t want, Load& result) {
    nvs_handle_t handle;
    const auto opened = nvs_open(space, NVS_READONLY, &handle);
    if (opened == ESP_ERR_NVS_NOT_FOUND) { result = Load::Empty; return false; }
    if (opened != ESP_OK) { result = Load::Failed; return false; }
    size_t size = want;
    const auto got = nvs_get_blob(handle, name, to, &size);
    nvs_close(handle);
    result = got == ESP_OK && size == want ? Load::Found : got == ESP_ERR_NVS_NOT_FOUND ? Load::Empty : Load::Failed;
    return result == Load::Found;
  }
  static bool write(const char* name, const void* from, size_t size) {
    nvs_handle_t handle;
    if (nvs_open(space, NVS_READWRITE, &handle) != ESP_OK) return false;
    const bool ok = nvs_set_blob(handle, name, from, size) == ESP_OK && nvs_commit(handle) == ESP_OK;
    nvs_close(handle);
    return ok;
  }
  Load load(RosterRecord& out) { Load r; read("phones", &out, sizeof(out), r); return r; }
  bool save(const RosterRecord& r) {
    if (!write("phones", &r, sizeof(r))) return false;
    boxOwned.store(r.count != 0);
    return true;
  }
  Load load(PowerRecord& out) { Load r; read("power", &out, sizeof(out), r); return r; }
  bool save(const PowerRecord& r) { return write("power", &r, sizeof(r)); }
  Load load(FloorRecord& out) { Load r; read("floor", &out, sizeof(out), r); return r; }
  bool save(const FloorRecord& r) { return write("floor", &r, sizeof(r)); }
};

struct BoxPolicy {
  uint8_t passes[32]{};
  bool passesReady = false;
  const uint8_t* pass() const { return passesReady ? passes : nullptr; }
  Cloud cloud() const {
    return {host, unsigned(MCO_PORT), registered.load() || claimWaiting.load(), claimState.load()};
  }
  // The network worker does the talking. This only says what is wanted.
  bool cloud(bool on, const char* label) {
    if (!on) {
      if (registered.load() || claimWaiting.load()) {
        if (!Identity::mark(2)) return false;
        cloudLeaving.store(true);
      }
      registered.store(false);
      claimWaiting.store(false);
      claimState.store(uint8_t(ClaimState::Idle));
      return true;
    }
    if (claimWaiting.load() || !passesReady) return false;
    char kept[87]{};
    Load found;
    if (label) {
      if (!BoxStore::write("label", label, 86)) return false;
    } else label = BoxStore::read("label", kept, 86, found) && Claim::labelValid(kept) ? kept : nullptr;
    if (!label) return false;
    memcpy(boxLabel, label, 86);
    boxLabel[86] = 0;
    claimState.store(uint8_t(ClaimState::Working));
    claimWaiting.store(true);
    return true;
  }
  bool apps() const { return boxApps.load(); }
  bool apps(bool on) {
    const uint8_t value = on;
    if (on != boxApps.load() && !BoxStore::write("apps", &value, 1)) return false;
    // A socket another app opened stays open after the apps go off, and its
    // pixel frames do not ask anyone (ws.cpp). closeOtherWays closes them on
    // WLED's own loop, where WLED itself works the sockets (ws.cpp:245-252).
    if (boxApps.exchange(on) && !on) boxAppsClosed.store(true);
    return true;
  }
};

std::atomic<bool> boxUpdating{false}, boxInstalled{false};

// The home port and the relay worker take turns with the box.
SemaphoreHandle_t boxTurn = nullptr;

struct BoxClock {
  struct Guard {
    Guard() { xSemaphoreTake(boxTurn, portMAX_DELAY); }
    ~Guard() { xSemaphoreGive(boxTurn); }
    Guard(const Guard&) = delete;
  };
  static uint32_t uptime() { return millis(); }
  // Our own update is the one that must not cut its own connection.
  static bool stopping() { return updating.load() && !boxUpdating.load(); }
};

// Whether a connection to the encrypted port came in on WLED's setup AP: by
// the address it reached, as BoxGuard tells the AP's web requests, or by the
// phone's own address being on the AP's network (viaSetupAp). An address it
// cannot read counts as the AP's.
struct BoxAddress {
  static bool isSetupAp(int fd) {
    sockaddr_in local{}, peer{};
    socklen_t localSize = sizeof(local), peerSize = sizeof(peer);
    const bool known = getsockname(fd, reinterpret_cast<sockaddr*>(&local), &localSize) == 0 &&
                       getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &peerSize) == 0 &&
                       local.sin_family == AF_INET && peer.sin_family == AF_INET;
    // Both in network order, as sin_addr is (IPAddress.h:83).
    const uint32_t ap = WiFi.softAPIP(), mask = WiFi.softAPSubnetMask();
    return viaSetupAp({known, local.sin_addr.s_addr, peer.sin_addr.s_addr, ap, mask});
  }
};

// The same steps WLED takes around an update (ota_update.cpp:194-265).
// Update.end() checks the image and only then makes it the next to start. If
// it cannot start, the bootloader goes back to the firmware running now.
struct BoxFlash {
  bool begin(size_t size) {
    if (updating.load() || Update.isRunning()) return false;
    ours_ = true;
    boxUpdating.store(true);
#if WLED_WATCHDOG_TIMEOUT > 0
    WLED::instance().disableWatchdog();
#endif
    UsermodManager::onUpdateBegin(true);
    strip.suspend();
    backupConfig();
    pauseEffects(strip);
    return Update.begin(size);
  }
  bool write(const uint8_t* data, size_t size) { return Update.write(const_cast<uint8_t*>(data), size) == size; }
  bool finish() {
    if (!Update.end(false)) { restore(); return false; }
    bootloopCheckOTA();
    boxInstalled.store(true);
    return true;
  }
  // Also after a begin() that never started: then nothing here is ours.
  void abort() {
    if (!ours_) return;
    if (Update.isRunning()) Update.abort();
    restore();
  }
private:
  bool ours_ = false;
  void restore() {
    ours_ = false;
    strip.resume();
    UsermodManager::onUpdateBegin(false);
#if WLED_WATCHDOG_TIMEOUT > 0
    WLED::instance().enableWatchdog();
#endif
    boxUpdating.store(false);
  }
};

// The other OTA slot, read and erased for OtherSlot.h. Only secureRun uses it,
// once this image has proven healthy.
struct BoxSlot {
  const esp_partition_t* part;
  unsigned reads = 0;
  bool read(uint32_t offset, uint8_t* to, size_t size) {
    // WLED's loop runs at this task's priority: give it a turn now and then.
    if (++reads % 32 == 0) vTaskDelay(1);
    return esp_partition_read(part, offset, to, size) == ESP_OK;
  }
  // The bootloader's own check of a whole image, which also says how long it is.
  bool imageLength(uint32_t& length) {
    static esp_image_metadata_t data;
    const esp_partition_pos_t pos{part->address, part->size};
    if (esp_image_verify(ESP_IMAGE_VERIFY_SILENT, &pos, &data) != ESP_OK) return false;
    length = data.image_len;
    return true;
  }
  // Keeps the slot or erases its first sector, which makes canRollBack() and
  // esp_ota_check_rollback_is_possible() false. Not
  // esp_ota_erase_last_boot_app_partition(): it goes by otadata, which a first
  // install over USB leaves blank, and erases the whole slot. False while an
  // update writes the slot, so a later pass asks again; an erase that fails is
  // tried again next boot, so a broken flash does not make every pass read it.
  static bool settle() {
    if (updating.load() || Update.isRunning()) return false;
    BoxSlot slot{esp_ota_get_next_update_partition(nullptr)};
    if (!slot.part) return true;
    static uint8_t buffer[1024];
    // Read through a pointer the compiler cannot see through, so the mark's
    // bytes stay in this image, where build.py looks for them.
    const char* mark = secureImageMark;
    __asm__ __volatile__("" : "+r"(mark));
    if (!eraseOtherSlot(otherSlotHolds(slot, buffer, sizeof(buffer), mark, sizeof(secureImageMark)))) return true;
    // The box's own updates write that slot in its turn (BoxFlash).
    BoxClock::Guard guard;
    if (updating.load() || Update.isRunning()) return false;
    if (!boxInstalled.load()) esp_partition_erase_range(slot.part, 0, slot.part->erase_size);
    return true;
  }
};

constexpr uint8_t updateKeys[2][65] = {MCO_UPDATE_KEYS};
// The build and signing tools look for this text, so what a release says about
// its server is what was compiled.
#define MCO_TEXT_(x) #x
#define MCO_TEXT(x) MCO_TEXT_(x)
constexpr char boxServer[] = "mcoServer=" MCO_HOST ":" MCO_TEXT(MCO_PORT);

// Only refuses. It is the first handler WLED's server asks, because usermods
// start before the server does (wled.cpp:546,635). What it refuses is
// rules::refused (BoxRules.h).
class BoxGuard : public AsyncWebHandler {
  static bool refused(AsyncWebServerRequest* request) {
    AsyncClient* client = request->client();
    // Over the setup AP as the encrypted port tells it (webViaSetupAp): the
    // box's AP address, or a phone on the AP's network that dialed the box's
    // home address. All in network order, as BoxAddress reads them. A client
    // with no connection left reports 0.
    const uint32_t local = client->localIP(), peer = client->remoteIP();
    const uint32_t ap = apActive ? uint32_t(WiFi.softAPIP()) : 0, mask = WiFi.softAPSubnetMask();
    const rules::WebAsk ask{request->url().c_str(), client->remoteIP() == IPAddress(127, 0, 0, 1),
                            webViaSetupAp({local != 0 && peer != 0, local, peer, ap, mask})};
    return rules::refused(ask, {boxOwned.load(), boxApps.load()});
  }
public:
  bool canHandle(AsyncWebServerRequest* request) override { return refused(request); }
  void handleUpload(AsyncWebServerRequest*, const String&, size_t, uint8_t*, size_t, bool) override {}
  void handleBody(AsyncWebServerRequest*, uint8_t*, size_t, size_t, size_t) override {}
  void handleRequest(AsyncWebServerRequest* request) override {
    // Enough for the app to find the box and ask for its label.
    if (request->method() == HTTP_GET && request->url().equals("/json/info")) {
      char text[96];
      rules::discoveryReply(text, sizeof(text), identity, unsigned(securePort), boxOwned.load());
      request->send(200, "application/json", text);
      return;
    }
    request->send(403, "text/plain", "This box is locked. Use the app it was set up with.");
  }
};

using Box = SecureBox<BoxWire, LocalServer, MbedCrypto, BoxStore, BoxPolicy, BoxFlash>;
// Set once, before boxState says ready. Use it only under BoxClock::Guard.
struct {
  Box* box;
  Roster<BoxStore>* roster;
  BoxPolicy* policy;
  LocalServer* local;
  SecureBuffers* buffers;
  const uint8_t *secret, *pub;
} boxOpen{};

// Called by the network worker (McoPower.cpp).
bool boxExchange(Connection& relay, const Sealed& sealed) {
  static RemoteBox<Connection, MbedCrypto>* remote = nullptr;
  if (boxState.load() != 1) return false;
  BoxClock::Guard guard;
  if (!remote) remote = new (std::nothrow) RemoteBox<Connection, MbedCrypto>;
  return remote && remote->exchange(sealed, relay, *boxOpen.box, *boxOpen.local, *boxOpen.buffers, boxOpen.secret,
                                    boxOpen.pub, identity, clockSeconds.load(), millis());
}
// True when `out` holds a list the relay has not confirmed yet.
bool boxPhones(char* out, size_t size, uint32_t& revision) {
  if (boxState.load() != 1) return false;
  BoxClock::Guard guard;
  if (revision == boxOpen.roster->revision() || !boxOpen.policy->pass()) return false;
  revision = boxOpen.roster->revision();
  return passList<MbedCrypto>(out, size, *boxOpen.roster, boxOpen.policy->pass());
}
void boxKeyText(char (&out)[44]) {
  uint8_t key[32];
  memcpy(key, boxOpen.pub, 32);
  tokenText(key, out);
}

void secureRun(void*) {
  static BoxStore store;
  // First, before anything that can wait. lockBox starts this task once per
  // boot and nothing starts it again, so boot() runs exactly once per boot,
  // as it must: a second call in the same boot would find this boot's own
  // mark and count it as a short power-on, and a count that includes the boot
  // it runs in lets two short power-ons and a long one open a recovery.
  static PowerCount<BoxStore> power(store);
  const bool powerOn = esp_reset_reason() == ESP_RST_POWERON;
  power.boot(powerOn);
  // A box that cannot open its port proves nothing about its power.
  const auto fail = [] {
    power.clear();
    boxState.store(2);
    vTaskDelete(nullptr);
  };
  static uint8_t secret[32], pub[32];
  Load found;
  if (!BoxStore::read("key", secret, sizeof(secret), found)) {
    // Made once, on the first start. The radio is on here, which the random
    // source needs. Unreadable is not the same as missing.
    while (found == Load::Empty && !WLED_CONNECTED && !apActive) vTaskDelay(pdMS_TO_TICKS(200));
    if (found != Load::Empty || !MbedCrypto::random(secret, 32) || !BoxStore::write("key", secret, 32)) fail();
  }
  using Server = SecureServer<BoxClock, BoxAddress, LocalServer, MbedCrypto, BoxStore, BoxPolicy, BoxFlash>;
  static BoxPolicy policy;
  static Roster<BoxStore> roster(store);
  static BoxFlash flash;
  const auto* slot = esp_ota_get_next_update_partition(nullptr);
  static uint8_t serverHash[32];
  const Part place[] = {{reinterpret_cast<const uint8_t*>(boxServer) + 10, sizeof(boxServer) - 11}};
  const bool named = MbedCrypto::hash(serverHash, place, 1);
  // Read once per boot. WLED may have started the previous image after the
  // new one kept crashing (util.cpp:1065, :1134), and the swap stays: below
  // a floor a healthy image raised, this one takes only an update.
  static SecurityFloor<BoxStore> securityFloor(store, MCO_SECURITY);
  static Box box(roster, policy, flash,
                 UpdateRules{MCO_BOARD, securityFloor.effective(), updateKeys, slot ? slot->size : 0, serverHash},
                 securityFloor.below());
  static LocalServer local;
  auto* buffers = new (std::nothrow) SecureBuffers;
  auto* server = buffers ? new (std::nothrow) Server(box, local, *buffers) : nullptr;
  // Only a real power cycle opens the short time to claim the box, and for a
  // box with an owner only after three short ones. That opens it once.
  if (!named || !server || !MbedCrypto::base(pub, secret) || !roster.begin(powerOn, power.count())) fail();
  if (roster.recovering()) power.clear();
  for (int i = 0; i < 32; ++i) snprintf(boxPublic + 2 * i, 3, "%02x", pub[i]);
  boxOwned.store(roster.count() != 0);
  // So the app can tell the new firmware from the old one after an update.
  // The ESP partition API checks the image before it returns its digest.
  uint8_t image[32];
  if (esp_partition_get_sha256(esp_ota_get_running_partition(), image) == ESP_OK)
    for (int i = 0; i < 32; ++i) snprintf(boxImage + 2 * i, 3, "%02x", image[i]);
  uint8_t apps = 0;
  if (BoxStore::read("apps", &apps, 1, found) && apps == 1 && roster.count()) boxApps.store(true);
  policy.passesReady = BoxStore::read("pass", policy.passes, 32, found);
  if (!policy.passesReady && found == Load::Empty) {
    while (!WLED_CONNECTED && !apActive) vTaskDelay(pdMS_TO_TICKS(200)); // as for the key
    policy.passesReady = MbedCrypto::random(policy.passes, 32) && BoxStore::write("pass", policy.passes, 32);
  }
  boxOpen = {&box, &roster, &policy, &local, buffers, secret, pub};
  boxState.store(1);
  bool lasted = false, slotSettled = false;
  for (;;) {
    if (!lasted && millis() >= PowerCount<BoxStore>::shortMillis) {
      power.lasted(); // this power-on was not short
      lasted = true;
    }
    unsigned sessions;
    {
      BoxClock::Guard guard;
      box.tick(millis());
      sessions = box.sessionsDone();
    }
    // Outside the turn: it may write NVS. Once this image has proven healthy,
    // the other slot keeps only a secure image (BoxSlot), once per boot.
    if (securityFloor.healthy(millis(), sessions) && !slotSettled) slotSettled = BoxSlot::settle();
    if (boxInstalled.load()) {
      vTaskDelay(pdMS_TO_TICKS(700)); // let the phone hear the answer
      doReboot = true;
      vTaskDelete(nullptr);
    }
    if (updating.load() || (!WLED_CONNECTED && !apActive)) {
      server->stop();
      vTaskDelay(pdMS_TO_TICKS(200));
    } else if (server->listening() || server->begin(securePort)) {
      server->step(secret, pub, identity, clockSeconds.load());
    } else vTaskDelay(pdMS_TO_TICKS(1000));
  }
}

BoxGuard boxGuard;

// E1.31, Art-Net and DDP. DDP has no switch at all (e131.cpp:32-84), so the
// listeners get a new receiver before WLED first starts them (wled.cpp:968).
void lightsPacket(e131_packet_t* packet, IPAddress from, byte protocol, size_t size) {
  if (rules::admitLights(boxApps.load())) handleE131Packet(packet, from, protocol, size);
}
void closeListener(ESPAsyncE131& listener) {
  listener.~ESPAsyncE131();
  new (&listener) ESPAsyncE131(lightsPacket);
}

void lockBox() {
  boxTurn = xSemaphoreCreateMutex();
  if (!boxTurn) { boxState.store(2); server.addHandler(&boxGuard); return; }
  closeListener(e131);
  closeListener(ddp);
  server.addHandler(&boxGuard);
  if (xTaskCreate(secureRun, "McoBox", 10240, nullptr, 1, nullptr) != pdPASS) boxState.store(2);
}

// WLED opens these again after a reconnect or a settings change, so this runs
// on every pass. None of it is written to the settings by itself. What closes
// is rules::closeOtherWays (BoxRules.h). Only a switch it turned off is
// written back; the others are left as WLED has them.
void closeOtherWays() {
  rules::OtherWays was{};
  was.arduinoOta = aOtaEnabled;   // wled.cpp:135,941
  was.serialRx = serialCanRX;     // wled_serial.cpp:75
  was.udp = udpConnected;         // udp.cpp:488: sync, live pixels and the JSON API over UDP
  was.udpRgb = udpRgbConnected;
  was.udp2 = udp2Connected;
#ifndef WLED_DISABLE_ESPNOW
  was.espNow = enableESPNow;
#endif
#ifndef WLED_DISABLE_MQTT
  was.mqtt = mqttEnabled;
#endif
#ifndef WLED_DISABLE_ALEXA
  was.alexa = alexaEnabled;
#endif
#ifndef WLED_DISABLE_HUESYNC
  was.hue = huePollingEnabled;
#endif
  rules::OtherWays now = was;
  rules::closeOtherWays(now, boxApps.load());
#ifdef WLED_ENABLE_WEBSOCKETS
  if (boxAppsClosed.exchange(false)) ws.closeAll(1008);  // policy violation
#endif
  auto closed = [](bool before, bool after) { return before && !after; };
  if (closed(was.arduinoOta, now.arduinoOta)) aOtaEnabled = false;
  if (closed(was.serialRx, now.serialRx)) serialCanRX = false;
  if (closed(was.udp, now.udp)) { notifierUdp.stop(); udpConnected = false; }
  if (closed(was.udpRgb, now.udpRgb)) { rgbUdp.stop(); udpRgbConnected = false; }
  if (closed(was.udp2, now.udp2)) { notifier2Udp.stop(); udp2Connected = false; }
#ifndef WLED_DISABLE_ESPNOW
  if (closed(was.espNow, now.espNow)) enableESPNow = false;
#endif
#ifndef WLED_DISABLE_MQTT
  if (closed(was.mqtt, now.mqtt)) mqttEnabled = false;
#endif
#ifndef WLED_DISABLE_ALEXA
  if (closed(was.alexa, now.alexa)) alexaEnabled = false;
#endif
#ifndef WLED_DISABLE_HUESYNC
  if (closed(was.hue, now.hue)) huePollingEnabled = false;
#endif
}

}  // namespace

// WLED asks this before it parses a state change from the network
// (mco_hooks.h). Only images with the lock build this file (McoPower.cpp,
// MCO_SECURE), so every other image keeps WLED's weak default, which admits
// everything. What passes is rules::admitStateFrom (BoxRules.h). Loopback is
// compared in the form the callers pass, uint32_t(IPAddress).
bool mcoAdmitState(const uint8_t* data, size_t len, uint32_t remoteIp) {
  return mco_power::rules::admitStateFrom(data, len, remoteIp == uint32_t(IPAddress(127, 0, 0, 1)), boxApps.load());
}
// The same for WLED's HTTP API over UDP and MQTT: rules::admitApi.
bool mcoAdmitApi() { return mco_power::rules::admitApi(); }
