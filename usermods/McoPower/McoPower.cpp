// SPDX-License-Identifier: EUPL-1.2
// Optional MCO power transport for the isolated ESP32 WLED build. No
// credentials are placed in WLED's settings, JSON responses or serial log.
#include <atomic>
#include <new>
#include <esp_app_desc.h>
#include <esp_heap_caps.h>
#include <esp_random.h>
#include <esp_tls.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include <mbedtls/sha256.h>
#include "Lighting.h"
#include "NvsTimers.h"
#include "Tunnel.h"
#include "Claim.h"
#include "McoPrivate.h"
#include "wled.h"
#include "mco_frame_clock.h"
// After Arduino, which gives INADDR_NONE its own meaning.
#include <lwip/sockets.h>
#ifdef MCO_SHARED
#include "Identity.h"
#endif
#ifdef MCO_SECURE
#include "RemoteBox.h"
#endif

#if !defined(MBEDTLS_SSL_CLI_C) || !defined(MBEDTLS_SSL_KEEP_PEER_CERTIFICATE) || \
    defined(CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY)
#error McoPower requires a TLS client with server authentication and retained peer certificates.
#endif

namespace {
using namespace mco_power;

constexpr char host[] = MCO_HOST;
constexpr char trust[] = MCO_CA_PEM;
#ifdef MCO_SHARED
// One image for every box. The board supplies both of these itself. They
// are written before the network worker first reads them.
char identity[13]{};
char token[44]{};
std::atomic<bool> registered{false};
std::atomic<uint8_t> claimState{uint8_t(ClaimState::Idle)};
std::atomic<bool> claimWaiting{false};
Claim claimRequest; // written only while claimWaiting is false
#ifdef MCO_SECURE
// A locked box takes nothing from the relay but its own encrypted sessions.
std::atomic<bool> cloudLeaving{false};
char boxLabel[87]{};  // written only while claimWaiting is false
#endif
#else
constexpr char identity[] = MCO_MAC;
constexpr char token[] = MCO_DEVICE_TOKEN;
#endif
static_assert(sizeof(identity) == 13 && sizeof(token) == 44 && sizeof(host) <= 254 &&
              sizeof(trust) > 100 && MCO_PORT > 0 && MCO_PORT <= 65535,
              "Invalid private provisioning data");

#ifdef MCO_SECURE
#define MCO_FEATURES "X-MCO-Sealed: 1\r\n"
constexpr uint32_t workerStack = 12288; // the handshake runs on it too
#else
#define MCO_FEATURES "X-MCO-Lights: 1\r\nX-MCO-Zones: 1\r\nX-MCO-Timed-Power: 1\r\nX-MCO-Tunnel: 1\r\n"
constexpr uint32_t workerStack = 10240;
#endif

struct Request {
  Command command;
  uint32_t sent;
};

struct Reply {
  char id[33];
  Text status;
};

QueueHandle_t requests = nullptr;
QueueHandle_t replies = nullptr;
std::atomic<uint32_t> clockSeconds{0};
std::atomic<bool> updating{false};
std::atomic<uint32_t> timerStatus{0};

// Bind to the verified hardware ID, the kit and this exact firmware image.
// Keep only the opaque digest prefix. See esp_app_desc.h:35,54 and pinned
// WLED ota_update.cpp:548–582 for the build's mbedTLS SHA-256 API.
bool timerBinding(uint8_t (&binding)[16]) {
  const auto* app = esp_app_get_description();
  uint8_t hash[32]{};
  if (!app || !memcmp(app->app_elf_sha256, hash, sizeof(hash))) return false;
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  const bool ok = mbedtls_sha256_starts(&ctx, 0) == 0 &&
      mbedtls_sha256_update(&ctx, app->app_elf_sha256, sizeof(hash)) == 0 &&
      mbedtls_sha256_update(&ctx, reinterpret_cast<const uint8_t*>(identity), sizeof(identity)) == 0 &&
#ifndef MCO_SHARED
      // A shared build gets its credential later. Its board ID is enough.
      mbedtls_sha256_update(&ctx, reinterpret_cast<const uint8_t*>(token), sizeof(token)) == 0 &&
#endif
      mbedtls_sha256_finish(&ctx, hash) == 0;
  mbedtls_sha256_free(&ctx);
  if (ok) memcpy(binding, hash, sizeof(binding));
  return ok;
}

// Guard internal memory even on a board with external RAM. WLED checks
// contiguous heap and eventually purges effects at low memory (54ad04bd,
// wled.cpp:194–232). Release a live session before reaching that threshold.
bool memoryAvailable(bool opening = false) {
  constexpr auto caps = MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL;
  return heap_caps_get_free_size(caps) >= (opening ? 80u : 28u) * 1024 &&
         heap_caps_get_largest_free_block(caps) >= (opening ? 36u : 18u) * 1024;
}

bool available() {
  return !updating.load() && clockSeconds.load() != 0;
}

// The network worker has no access to WLED state. A single request and
// matching reply cross to the owner of the strip. A delayed reply can
// never be reused for a subsequent request.
[[maybe_unused]] bool dispatch(const Command& command, char (&body)[130]) {
  Request request{command, millis()};
  Reply answer{};
  const uint32_t limit = command.timed() ? 4250 : 1250;
  if (xQueueSend(requests, &request, 0) != pdTRUE) return false;
  do {
    const uint32_t elapsed = millis() - request.sent;
    if (elapsed >= limit ||
        xQueueReceive(replies, &answer, pdMS_TO_TICKS(limit - elapsed)) != pdTRUE) return false;
  } while (strcmp(answer.id, command.id));
  snprintf(body, sizeof(body), "%s %s", answer.id, answer.status);
  return true;
}

// WLED's own web server, reached through the loopback interface. A request
// from the relay takes the same path, locks and checks as one from a phone
// on the home network. No WLED state is touched from this task.
class LocalServer {
  int fd = -1;
  uint32_t started = 0;
  bool wait(bool reading) {
    // No clock check here. At home the box must work without the internet,
    // and the relay connection checks the time itself.
    while (!updating.load() && memoryAvailable() && uint32_t(millis() - started) < 6000) {
      fd_set set;
      FD_ZERO(&set);
      FD_SET(fd, &set);
      timeval step{0, 100000};
      const int n = select(fd + 1, reading ? &set : nullptr, reading ? nullptr : &set, nullptr, &step);
      if (n < 0) return false;
      if (n) return true;
    }
    return false;
  }
public:
  ~LocalServer() { close(); }
  void close() {
    if (fd >= 0) ::close(fd);
    fd = -1;
  }
  bool open() {
    close();
    started = millis();
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) < 0) return false;
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(80); // wled.h:1048, wled.cpp server(80)
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0) return true;
    if (errno != EINPROGRESS || !wait(false)) return false;
    int error = 0;
    socklen_t size = sizeof(error);
    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && !error;
  }
  int read(char* to, size_t size) {
    if (fd < 0 || !wait(true)) return -1;
    return ::recv(fd, to, size, 0);
  }
  bool write(const char* from, size_t size) {
    while (size) {
      if (fd < 0 || !wait(false)) return false;
      const int n = ::send(fd, from, size, 0);
      if (n <= 0) return false;
      from += n;
      size -= size_t(n);
    }
    return true;
  }
};

#ifdef MCO_SECURE
class Connection;
bool boxExchange(Connection&, const Sealed&);
bool boxPhones(char* out, size_t size, uint32_t& revision);
void boxKeyText(char (&out)[44]);
#endif

class Connection {
  esp_tls_t* tls = nullptr;
  Validity validity;
  TunnelBuffers* buffers = nullptr;
  uint32_t tunnelStarted = 0;
  static inline TunnelGate tunnelGate;
#ifdef MCO_SECURE
  uint32_t listed = 0; // the phone list this connection has delivered
#endif

  bool tunnelCurrent() const { return trusted() && uint32_t(millis() - tunnelStarted) < 20000; }

  bool trusted() const {
    return available() && memoryAvailable() && validity.includes(clockSeconds.load());
  }

  bool exchange(Response& response, const char* result = nullptr) {
    if (!trusted()) return false;
    char buffer[768];
    const int count = snprintf(
        buffer, sizeof(buffer),
        "%s /v1/device/%s/%s HTTP/1.1\r\nHost: %s:%u\r\n"
        "Authorization: Bearer %s\r\nConnection: keep-alive\r\n"
        MCO_FEATURES "%s"
        "Content-Type: text/plain\r\nContent-Length: %u\r\n\r\n%s",
        result ? "POST" : "GET", identity, result ? "result" : "poll",
        host, unsigned(MCO_PORT), token, (timerStatus.load() & 4) ? "X-MCO-Timers: 1\r\n" : "",
        result ? unsigned(strlen(result)) : 0u,
        result ? result : "");
    if (count <= 0 || size_t(count) >= sizeof(buffer)) return false;
    // No application retries. Abort the entire connection after short I/O.
    if (esp_tls_conn_write(tls, buffer, count) != count) return false;

    return receive(response, result ? 5000 : 23000);
  }

  bool receive(Response& response, uint32_t timeout) {
    char buffer[768];
    const uint32_t started = millis();
    while (available() && uint32_t(millis() - started) < timeout) {
      const auto n = esp_tls_conn_read(tls, buffer, sizeof(buffer));
      if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
#ifdef MCO_SHARED
        // A new owner's phone is waiting. Do not finish an idle poll first.
        if (timeout > 20000 && claimWaiting.load()) return false;
#endif
#ifdef MCO_SECURE
        if (timeout > 20000 && cloudLeaving.load()) return false;
#endif
        vTaskDelay(pdMS_TO_TICKS(30));
        if (!memoryAvailable()) return false;
        continue;
      }
      if (n <= 0 || !response.feed(buffer, n)) return false;
      if (response.complete()) return trusted();
    }
    return false;
  }

public:
  ~Connection() {
    if (tls) esp_tls_conn_destroy(tls);
    delete buffers;
  }

  // The byte stream used by serveTunnel. Any failure ends this session.
  int read(char* to, size_t size) {
    while (tunnelCurrent()) {
      const auto n = esp_tls_conn_read(tls, to, size);
      if (n != ESP_TLS_ERR_SSL_WANT_READ && n != ESP_TLS_ERR_SSL_WANT_WRITE) return n;
      vTaskDelay(pdMS_TO_TICKS(10));
    }
    return -1;
  }
  bool write(const char* from, size_t size) {
    while (size) {
      if (!tunnelCurrent()) return false;
      const auto n = esp_tls_conn_write(tls, from, size);
      if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
        vTaskDelay(pdMS_TO_TICKS(10));
        continue;
      }
      if (n <= 0) return false;
      from += n;
      size -= size_t(n);
    }
    return true;
  }
  bool piece(const char* data, size_t size) { return writeChunk(*this, data, size); }
  bool finish() { return writeLastChunk(*this); }
  template <class T>
  bool fetchBody(const T& c) {
    char line[420];
    const int n = snprintf(line, sizeof(line),
        "GET /v1/device/%s/body/%s HTTP/1.1\r\nHost: %s:%u\r\n"
        "Authorization: Bearer %s\r\nConnection: keep-alive\r\n\r\n",
        identity, c.id, host, unsigned(MCO_PORT), token);
    return n > 0 && size_t(n) < sizeof(line) && write(line, size_t(n));
  }
  template <class T>
  bool startReply(const T& c, unsigned status) {
    char line[520];
    const int n = snprintf(line, sizeof(line),
        "POST /v1/device/%s/reply/%s HTTP/1.1\r\nHost: %s:%u\r\n"
        "Authorization: Bearer %s\r\nConnection: keep-alive\r\nX-MCO-Status: %u\r\n"
        "Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        identity, c.id, host, unsigned(MCO_PORT), token, status);
    return n > 0 && size_t(n) < sizeof(line) && write(line, size_t(n));
  }

#ifndef MCO_SECURE
  bool tunnel(const Tunnel& c) {
    const uint64_t utc = uint64_t(clockSeconds.load()) * 1000;
    // The whole-second clock can lag the relay's milliseconds slightly.
    if (!tunnelGate.accept(c, utc) || !memoryAvailable()) return false;
    if (!buffers) buffers = new (std::nothrow) TunnelBuffers;
    if (!buffers) return false;
    tunnelStarted = millis();
    LocalServer local;
    if (!serveTunnel(c, *this, local, *buffers)) return false;
    Response ack;
    return receive(ack, 5000) && !strcmp(ack.body(), "OK");
  }
#else
  bool sealed(const Sealed& c) {
    const uint64_t utc = uint64_t(clockSeconds.load()) * 1000;
    if (!tunnelGate.accept(c.until, utc) || !memoryAvailable()) return false;
    tunnelStarted = millis();
    Response ack;
    return boxExchange(*this, c) && receive(ack, 5000) && !strcmp(ack.body(), "OK");
  }
  // The box alone decides which phones the relay lets through.
  bool phones() {
    static char list[passListSize]; // one network worker
    uint32_t revision = listed;
    if (!boxPhones(list, sizeof(list), revision)) return revision == listed;
    char line[400];
    const int n = snprintf(line, sizeof(line),
        "POST /v1/device/%s/phones HTTP/1.1\r\nHost: %s:%u\r\nAuthorization: Bearer %s\r\n"
        "Connection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: %u\r\n\r\n",
        identity, host, unsigned(MCO_PORT), token, unsigned(strlen(list)));
    tunnelStarted = millis();
    Response ack;
    if (n <= 0 || size_t(n) >= sizeof(line) || !write(line, size_t(n)) || !write(list, strlen(list)) ||
        !receive(ack, 5000) || strcmp(ack.body(), "OK")) return false;
    listed = revision;
    return true;
  }
  // Without an owner, or when the owner wants it, the relay forgets this box.
  bool leave() {
    char line[320];
    const int n = snprintf(line, sizeof(line),
        "POST /v1/device/%s/release HTTP/1.1\r\nHost: %s:%u\r\nAuthorization: Bearer %s\r\n"
        "Connection: close\r\nContent-Length: 0\r\n\r\n", identity, host, unsigned(MCO_PORT), token);
    const unsigned status = n > 0 && size_t(n) < sizeof(line) ? ask(line, size_t(n)) : 0;
    return status == 200 || status == 401; // 401: it does not know this box
  }
#endif

#ifdef MCO_SHARED
  ClaimState claim() {
    char line[640];
#ifdef MCO_SECURE
    char key[44];
    boxKeyText(key);
    const int n = Claim::locked(line, sizeof(line), identity, host, unsigned(MCO_PORT), token, boxLabel, key);
#else
    const int n = claimRequest.request(line, sizeof(line), identity, host, unsigned(MCO_PORT), token);
#endif
    const unsigned status = n ? ask(line, size_t(n)) : 0;
    return status ? claimResult(status) : ClaimState::Failed;
  }
  // Sends one request and returns the answer's status, or 0.
  unsigned ask(const char* line, size_t size) {
    tunnelStarted = millis();
    if (!write(line, size)) return 0;
    auto* head = new (std::nothrow) Head;
    if (!head) return 0;
    unsigned result = 0;
    while (!head->complete()) {
      const int got = read(head->space(), head->room());
      if (got <= 0 || !head->advance(size_t(got))) break;
    }
    if (head->complete()) result = head->status;
    delete head;
    return result;
  }
#endif

  bool open() {
    if (!available() || !memoryAvailable(true)) return false;
    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    const auto* pem = reinterpret_cast<const unsigned char*>(trust);
    bool valid = mbedtls_x509_crt_parse(&ca, pem, sizeof(trust)) == 0 && validity.intersect(&ca);
    mbedtls_x509_crt_free(&ca);
    if (!valid || !trusted() || !memoryAvailable(true)) return false;
    esp_tls_cfg_t config{};
    config.cacert_buf = pem;
    config.cacert_bytes = sizeof(trust);
    config.common_name = host;
    config.skip_common_name = false;
    config.timeout_ms = 6000;
    config.non_block = true;
    tls = esp_tls_init();
    if (!tls) return false;
    const uint32_t started = millis();
    for (;;) {
      const int result = esp_tls_conn_new_async(host, strlen(host), MCO_PORT, &config, tls);
      if (result < 0 || uint32_t(millis() - started) >= 6000 || !available()) return false;
      if (result == 1) break;
      // No spin loop while the server is still negotiating TLS.
      vTaskDelay(pdMS_TO_TICKS(20));
    }
    auto* ssl = static_cast<mbedtls_ssl_context*>(esp_tls_get_ssl_context(tls));
    return ssl && !mbedtls_ssl_get_verify_result(ssl) &&
           validity.intersect(mbedtls_ssl_get_peer_cert(ssl)) && trusted();
  }

#ifdef MCO_SECURE
  bool poll() {
    if (!phones()) return false;
    Sealed request;
    {
      Response response;
      if (!exchange(response)) return false;
      if (!strcmp(response.body(), "WAIT")) return true;
      if (!parseSealed(response.body(), response.size(), request)) return false;
    }
    return sealed(request);
  }
#else
  bool poll() {
    Command command{};
    {
      Response response;
      if (!exchange(response)) return false;
      if (!strcmp(response.body(), "WAIT")) return true;
      Tunnel request;
      if (parseTunnel(response.body(), response.size(), request)) return tunnel(request);
      if (!parse(response.body(), response.size(), command)) return false;
    }
    char body[130];
    if (!dispatch(command, body)) return false;
    Response ack;
    return exchange(ack, body) && !strcmp(ack.body(), "OK");
  }
#endif
};

#ifdef MCO_SHARED
void register_(Connection& session) {
  // Wi-Fi is up here, which esp_random needs.
  auto result = ClaimState::Failed;
  if (token[0] || Identity::create(token)) result = session.claim();
#ifdef MCO_SECURE
  if (cloudLeaving.load()) return; // the owner changed their mind meanwhile
#endif
  if (result == ClaimState::Done) {
    if (Identity::registered()) registered.store(true);
    else result = ClaimState::Failed;
  }
  claimState.store(uint8_t(result));
  claimWaiting.store(false);
}
#endif

void run(void*) {
  unsigned backoff = 2;
  for (;;) {
#ifdef MCO_SECURE
    if (cloudLeaving.load()) {
      Connection session;
      if (session.open() && session.leave()) {
        // Turned on again meanwhile: the claim below comes next.
        if (Identity::mark(0)) cloudLeaving.store(false);
        backoff = 2;
      } else {
        vTaskDelay(pdMS_TO_TICKS(1000 * backoff));
        if (backoff < 64) backoff *= 2;
      }
      continue;
    }
#endif
#ifdef MCO_SHARED
    if (claimWaiting.load()) {
      backoff = 2;
      Connection session;
      // One attempt. The phone shows the result and can ask again.
      if (session.open()) register_(session);
      else {
        claimState.store(uint8_t(ClaimState::Failed));
        claimWaiting.store(false);
      }
      continue;
    }
    if (!registered.load()) {
      vTaskDelay(pdMS_TO_TICKS(500));
      continue;
    }
#endif
    {
      Connection session;
      if (session.open()) {
        while (session.poll()) {
          backoff = 2;
          vTaskDelay(pdMS_TO_TICKS(25));
        }
      }
    }
    // Heap pressure and TLS failures must not turn into a reconnect storm.
#ifdef MCO_SHARED
    for (uint32_t left = 1000 * backoff + esp_random() % 1000; left && !claimWaiting.load();) {
#ifdef MCO_SECURE
      if (cloudLeaving.load()) break;
#endif
      const uint32_t step = left < 250 ? left : 250;
      vTaskDelay(pdMS_TO_TICKS(step));
      left -= step;
    }
#else
    vTaskDelay(pdMS_TO_TICKS(1000 * backoff + esp_random() % 1000));
#endif
    if (backoff < 64) backoff *= 2;
  }
}

// All WLED references below are to 54ad04bd. Only the main loop accesses
// Toki, bri or the strip. NTP sets UTC before WLED's timezone conversion
// (ntp.cpp:310–326,351). Reject manually supplied and UDP peer clocks.
uint64_t timerTime() {
  if (updating.load() || doReboot || !ntpEnabled ||
      toki.getTimeSource() != TOKI_TS_NTP || !mco_frame::recentResponse(14u * 3600u)) return 0;
  const auto time = toki.getTime();
  if (time.sec < 1704067200u) return 0;
  return uint64_t(time.sec) * 1000 + time.ms;
}

uint64_t currentTime() { return WLED_CONNECTED ? timerTime() : 0; }

bool master() { return bri > 0; } // json.cpp:651

// udp.cpp:19–54,104–145,201–203,473–475. A follow-up for a *previous*
// local edit re-encodes live colors and segment options. NO_NOTIFY avoids
// creating a new packet, but cannot retract an already pending retry.
bool syncRetryPending() {
  return udpConnected && syncGroups && sendNotificationsRT &&
      notificationSentCallMode != CALL_MODE_INIT && notificationCount < udpNumRetries;
}

void setMaster(bool on) {
  // Same explicit power and unfreeze semantics as json.cpp:383–397, with
  // per-request suppression of UDP notifications (json.cpp:432,
  // led.cpp:42–54,156–168). No effect, layout or bus configuration writes.
  if (master() == on) return;
  toggleOnOff();
  if (master()) {
    for (size_t i = 0; i < strip.getSegmentsNum(); ++i) strip.getSegment(i).freeze = false;
  }
  stateUpdated(CALL_MODE_NO_NOTIFY);
}

// Pinned 54ad04bd FX.h:143–171,227–228. The public transport uses its
// own allowlist, never raw mode numbers, custom macros or preset slots.
// FX.cpp:139,319,328,447,461,524,540,578,639,682,967,2906,2930.
// Rainbow uses the spectrum along the run. Colorloop is a different mode.
constexpr uint8_t looks[] = {
  FX_MODE_STATIC, FX_MODE_BREATH, FX_MODE_COLOR_WIPE, FX_MODE_COLOR_SWEEP,
  FX_MODE_RAINBOW_CYCLE, FX_MODE_FADE, FX_MODE_THEATER_CHASE, FX_MODE_RUNNING_LIGHTS,
  FX_MODE_TWINKLE, FX_MODE_CHASE_COLOR, FX_MODE_STATIC_PATTERN, FX_MODE_TRI_STATIC_PATTERN
};

bool inspectLights(const mco_power::Zone& zone, mco_power::State& state) {
  // FX.h:441–475,665–673,988–995, FX_fcn.cpp:1169–1195. Never assume
  // a whole-controller capability means every attached output supports it.
  if (!bri || realtimeMode || strip.isMatrix || currentLedmap || doInitBusses || loadLedmap >= 0 ||
      currentPlaylist >= 0 || nightlightActive || *mco_frame::configuration()) return false;
  const bool scoped = zone.present();
  const uint16_t totalLength = strip.getLengthTotal();
  if (zone.id >= strip.getSegmentsNum() || (!scoped && strip.getSegmentsNum() != 1)) return false;
  const auto& seg = strip.getSegment(zone.id);
  if (!seg.isActive() || (!scoped && !seg.on) || seg.freeze || seg.stop > totalLength ||
      seg.start != zone.start || seg.stop != (scoped ? zone.stop() : totalLength) ||
      seg.grouping != 1 || seg.spacing || seg.offset || seg.mirror || seg.blendMode ||
      !seg.opacity || !(seg.getLightCapabilities() & 1)) return false;
  if (scoped) {
    // FX.h:441–462,987–995 and FX.cpp:144–159. Even an off section
    // must not overlap the target or copy its pixels elsewhere.
    for (unsigned i = 0; i < strip.getSegmentsNum(); ++i) {
      if (i == zone.id) continue;
      const auto& other = strip.getSegment(i);
      if (zone.overlaps(other.start, other.stop) ||
          (other.isActive() && other.mode == FX_MODE_COPY && other.custom3 == zone.id)) return false;
    }
  }
  // A default /ledmap.json can be active even with map number zero.
  // FX_fcn.cpp:2336–2344,2458–2461, FX.h:1002–1005.
  for (uint16_t i = 0; i < totalLength; ++i)
    if (strip.getMappedPixelIndex(i) != i) return false;
  if (!fixedOrder(BusManager::getColorOrderMap(), seg.start, seg.stop)) return false;
  uint32_t total = 0;
  uint8_t channels = 0;
  for (size_t i = 0; i < BusManager::getNumBusses(); ++i) {
    const Bus* bus = BusManager::getBus(i);
    if (!bus) return false;
    // bus_manager.h:133–166. Exactly one physical bus must cover the
    // entire requested range. Reject a second bus even for a single pixel.
    const uint32_t first = bus->getStart(), end = first + bus->getLength();
    if (scoped) {
      if (!zone.overlaps(first, end)) continue;
      if (channels || first > zone.start || end < zone.stop()) return false;
    } else if (first != total) return false;
    if (!bus->isOk() || bus->isPlaceholder() || bus->isVirtual() || !bus->isDigital() ||
        bus->getChannelLayout().custom ||
        !bus->hasRGB() || !bus->getLength()) return false;
    const unsigned white = Bus::getGlobalAWMode() == AW_GLOBAL_DISABLED ?
                           bus->getAutoWhiteMode() : Bus::getGlobalAWMode();
    const bool manual = bus->hasWhite() && (white == RGBW_MODE_MANUAL_ONLY || white == RGBW_MODE_DUAL);
    const uint8_t active = 1 | (manual ? 2 : 0) | (manual && bus->hasCCT() && !strip.cctFromRgb ? 4 : 0);
    if (!scoped && i && active != channels) return false;
    // bus_manager.cpp:426–430. Bind the pin(s), chip and order of every
    // covered bus, including whole-run timers crossing multiple outputs.
    mco_power::Output output{};
    if (!bus->getPins() || bus->getPins() > sizeof(output.pins)) return false;
    bus->getPins(output.pins);
    output.start = bus->getStart();
    output.length = bus->getLength();
    output.skip = bus->skippedLeds();
    output.type = bus->getType();
    output.order = bus->getColorOrder();
    output.white = white;
    output.reversed = bus->isReversed();
    output.correctWB = strip.correctWB;
    output.cctFromRgb = strip.cctFromRgb;
    if (!total) state.output = output;
    state.route = output.extend(state.route);
    channels = active;
    total += bus->getLength();
  }
  if (!channels || (!scoped && total != seg.stop) ||
      (channels & seg.getLightCapabilities()) != channels) return false;
  state.zone = zone;
  state.on = seg.on;
  // led.cpp:81–150,156–194. Calling stateUpdated during a global fade
  // would restart brightness interpolation and can reset the FX timebase.
  const uint16_t target = uint16_t(bri) << 8;
  state.writable = !syncRetryPending() && !transitionActive &&
      !strip.isPoweringOn() && !strip.isPoweringOff() && briT16 == target && briOld16 == target;
  state.count = seg.stop - seg.start;
  state.channels = channels;
  state.master = bri;
  state.level = seg.opacity;
  state.reversed = seg.reverse;
  state.temperature = seg.cct;
  state.effect = seg.mode;
  state.palette = seg.palette;
  state.speed = seg.speed;
  state.intensity = seg.intensity;
  state.preset = currentPreset;
  // FX.h:461–478, json.cpp:302–310. Preserve local edits to advanced controls.
  state.custom = uint32_t(seg.custom1) | (uint32_t(seg.custom2) << 8) |
      (uint32_t(seg.custom3) << 16) | (uint32_t(seg.check1) << 21) |
      (uint32_t(seg.check2) << 22) | (uint32_t(seg.check3) << 23) |
      (uint32_t(seg.soundSim) << 24);
  // colors.h:23–27. Wire order is RGBA-like, with dedicated white last.
  for (int i = 0; i < 3; ++i) state.colors[i] = (seg.colors[i] << 8) | W(seg.colors[i]);
  return true;
}

bool writeLights(const mco_power::Zone& zone, Action action, const Options& opt) {
  // Only invoked immediately after inspectLights under the same JSON lock.
  // json.cpp:194–202, FX_fcn.cpp:700–719. A section power toggle preserves
  // its opacity. Never change global power or unfreeze sibling sections.
  auto& seg = strip.getSegment(zone.id);
  if (zone.present() && action != Action::Look) {
    if (action == Action::Level) seg.setOpacity(opt.level);
    else if (action == Action::Start || action == Action::End)
      seg.setOption(SEG_OPTION_ON, action == Action::Start);
    else return false;
    stateUpdated(CALL_MODE_NO_NOTIFY);
    return action == Action::Level ? seg.opacity == opt.level : seg.on == (action == Action::Start);
  }
  if (action == Action::End) { setMaster(false); return !master(); }
  if (action == Action::Level) {
    bri = opt.level;
    stateUpdated(CALL_MODE_NO_NOTIFY);
    return bri == opt.level;
  }
  if (action != Action::Look || opt.motion >= sizeof(looks)) return false;
  const uint8_t effect = looks[opt.motion];
  if (effect >= strip.getModeCount() || !strncmp_P("RSVD", strip.getModeData(effect), 4)) return false;
  // FX_fcn.cpp:672–712,721–762, json.cpp:288–301, led.cpp:156–186.
  // Keep wiring, direction, master level and the current white point unless
  // a temperature was requested. Never broadcast this change to a group.
  seg.setMode(effect, false);
  seg.setPalette(0);
  seg.setOpacity(opt.level);
  if (opt.temperature < 256) seg.setCCT(opt.temperature);
  seg.speed = opt.speed;
  seg.intensity = opt.intensity;
  for (int i = 0; i < 3; ++i) {
    const uint32_t value = opt.colors[i];
    seg.setColor(i, (value >> 8) | (value << 24));
  }
  stateChanged = true;
  stateUpdated(CALL_MODE_NO_NOTIFY);
  mco_power::State result{};
  return inspectLights(zone, result) && result.effect == effect && result.palette == 0 &&
      result.level == opt.level && result.speed == opt.speed && result.intensity == opt.intensity &&
      (opt.temperature == 256 || result.temperature == opt.temperature) &&
      !memcmp(result.colors, opt.colors, sizeof(opt.colors));
}

}  // namespace
#ifdef MCO_SECURE
#ifndef MCO_SHARED
#error A locked box needs the shared build.
#endif
#include "BoxLock.h"
#endif
namespace {

class McoPower : public Usermod {
  Gate gate;
  TimedPower timed;
  LightBank lighting;
  NvsTimers timers;
  bool configured = false;
  bool running = false;
  bool firstLoop = true;
  uint32_t checked = 0;
  uint32_t lastStart = 0;

  void publishTimers() {
    timerStatus.store(uint32_t(lighting.persistent()) |
        (uint32_t(lighting.awaitingClock()) << 1) |
        (uint32_t(lighting.supportsTimers()) << 2) |
        (uint32_t(lighting.resumedTimers()) << 8) |
        (uint32_t(lighting.skippedTimers()) << 16));
  }
public:
  void setup() override {
    // WLED's own canonical identity (wled.cpp:499–516,546, json.cpp:933).
#ifdef MCO_SHARED
    if (escapedMac.length() != 12) return;
    memcpy(identity, escapedMac.c_str(), sizeof(identity));
    bool on = false;
    Identity::load(token, on);
    registered.store(on);
    if (on) claimState.store(uint8_t(ClaimState::Done));
#ifdef MCO_SECURE
    cloudLeaving.store(Identity::stage() == 2);
#endif
#ifdef MCO_SECURE
    closeOtherWays();
    lockBox();
#endif
#else
    if (strcmp(escapedMac.c_str(), identity)) return;
#endif
    requests = xQueueCreate(1, sizeof(Request));
    replies = xQueueCreate(1, sizeof(Reply));
    configured = requests && replies;
    uint8_t binding[16]{};
    // wled.cpp:523–554, cfg.cpp:823–849. A factory reset formats only
    // WLED_FS (set.cpp:691–695, button.cpp:332–337). Reject old NVS data
    // before WLED recreates /cfg.json. Boot presets run AFTER setup, so
    // defer checking live state until a trusted clock exists in loop().
    if (configured) {
      auto* storage = timerBinding(binding) && timers.open() ? &timers : nullptr;
      if (lighting.begin(storage, binding) && !WLED_FS.exists("/cfg.json")) lighting.invalidate();
      publishTimers();
    }
  }

#ifdef MCO_SECURE
  // Straight after WLED opened its network services (wled.cpp:1101).
  void connected() override { closeOtherWays(); }
#endif

  void onUpdateBegin(bool begin) override { updating.store(begin); }

  // 54ad04bd json.cpp:896, um_manager.cpp:41-45. Only advertise whether
  // this board accepted its kit and has time for TLS. Never expose the
  // credential, relay address or provisioned identity in local diagnostics.
  void addToJsonInfo(JsonObject& root) override {
    root[F("mcoPower")] = !configured ? 0 : (available() ? 2 : 1);
    if (!configured) return;
#if defined(MCO_SHARED) && !defined(MCO_SECURE)
    // The phone needs the server's name and how far registration got. The
    // board's credential is never readable.
    JsonObject cloud = root.createNestedObject(F("mcoCloud"));
    cloud[F("host")] = host;
    cloud[F("port")] = MCO_PORT;
    cloud[F("on")] = registered.load();
    cloud[F("state")] = claimState.load();
#endif
#ifdef MCO_SECURE
    // For printing the label. Until the box has an owner only its own setup
    // network and the box itself can read this (BoxGuard).
    if (boxState.load() == 1 && !boxOwned.load()) root[F("mcoKey")] = boxPublic;
    root[F("mcoLock")] = boxState.load();
    if (boxState.load() == 1 && *boxImage) root[F("mcoImage")] = boxImage;
    root[F("mcoRelease")] = releaseFormat;
#endif
    const uint32_t status = timerStatus.load();
    JsonObject info = root.createNestedObject(F("mcoTimers"));
    info[F("ready")] = bool(status & 1);
    info[F("waiting")] = bool(status & 2);
    info[F("resumed")] = (status >> 8) & 255;
    info[F("skipped")] = (status >> 16) & 255;
  }

#if defined(MCO_SHARED) && !defined(MCO_SECURE)
  // 54ad04bd json.cpp:509, um_manager.cpp:43-47. Reached from the home
  // network only: the tunnel's allowlist has no such key (Tunnel.h).
  void readFromJsonState(JsonObject& root) override {
    JsonObject cloud = root[F("mcoCloud")];
    if (cloud.isNull() || !configured || claimWaiting.load()) return;
    Claim next;
    if (!next.set(cloud[F("label")], cloud[F("phone")])) {
      claimState.store(uint8_t(ClaimState::BadLabel));
      return;
    }
    claimRequest = next;
    claimState.store(uint8_t(ClaimState::Working));
    claimWaiting.store(true);
  }
#endif

  void loop() override {
#ifdef MCO_SECURE
    closeOtherWays();
#endif
    if (!configured) return;
    // presets.cpp:50, json.cpp:503, wled.cpp:104,249–251. A boot preset
    // may enqueue map 0. Let WLED finish applying it, then verify the
    // actual mapping via inspectLights before any timer is rearmed.
    const bool startupMap = firstLoop && loadLedmap == 0 && lighting.awaitingClock();
    firstLoop = false;
    if (startupMap && !doInitBusses && master() && ntpEnabled && !updating.load()) return;
    // wled.cpp:104,239–251. The old outputs still exist when usermods
    // run. Drop previous reviews and timers before the pending rebuild.
    if (doInitBusses || loadLedmap >= 0 || !master() || !ntpEnabled || updating.load()) {
      lighting.invalidate();
      publishTimers();
    }
    if (doReboot) return;
    const uint32_t now = millis();
    const bool watch = now - checked >= 250;
    if (watch) {
      checked = now;
      clockSeconds.store(uint32_t(currentTime() / 1000));
#ifdef MCO_SHARED
      // No worker and no memory use until this box is wanted online.
#ifdef MCO_SECURE
      const bool wanted = registered.load() || claimWaiting.load() || cloudLeaving.load();
#else
      const bool wanted = registered.load() || claimWaiting.load();
#endif
#else
      constexpr bool wanted = true;
#endif
      if (wanted && !running && available() && (!lastStart || now - lastStart >= 30000) && memoryAvailable(true)) {
        lastStart = now;
        running = xTaskCreate(run, "McoPower", workerStack, nullptr, 1, nullptr) == pdPASS;
      }
    }
    // A local timer is independent of relay reachability and TLS startup.
    if (!running && !(watch && lighting.waiting() && (!lighting.awaitingClock() || timerTime()))) return;
    Request request{};
    const bool received = !timed.waiting() && xQueueReceive(requests, &request, 0) == pdTRUE;
    if (!received && !(watch && lighting.waiting()) &&
        !(timed.waiting() && (watch || doInitBusses || loadLedmap >= 0 || realtimeMode ||
                              timed.needsPoll(currentTime(), now, master())))) return;
    // Serialize the read, any state change and the acknowledgment with
    // WLED's asynchronous JSON writes. A busy controller declines the request.
    JSONBufferGuard guard(JSON_LOCK_REMOTE);
    // A concurrent local reader may briefly hold the lock. Recheck on
    // the next pass, including the three-second deadline and state guard.
    if (!guard && !received) return;
    const bool online = WLED_CONNECTED;
    const auto localUtc = guard ? timerTime() : 0;
    const bool ready = guard && !realtimeMode && memoryAvailable();
    if (guard && lighting.waiting()) {
      lighting.tick(localUtc, ready, writeLights, inspectLights, timerTime, online);
      publishTimers();
    }
    if (!received && !timed.waiting()) return;
    const auto utc = ready ? currentTime() : 0;
    const bool safe = utc && (!received || uint32_t(millis() - request.sent) < 1000);
    const bool canWrite = safe && !syncRetryPending() && !doInitBusses && loadLedmap < 0;
    Reply reply{};
    if (timed.waiting()) {
      const auto step = timed.poll(utc, millis(), canWrite, master(), request.command);
      if (step == TimedPower::Step::Waiting) return;
      if (step == TimedPower::Step::Refused) {
        memcpy(reply.id, request.command.id, sizeof(reply.id));
        strcpy(reply.status, "BUSY");
        xQueueOverwrite(replies, &reply);
        return;
      }
    }
    memcpy(reply.id, request.command.id, sizeof(reply.id));
    if (request.command.action == Action::Clock) {
      if (timed.review(gate, request.command, utc, canWrite, master()))
        snprintf(reply.status, sizeof(reply.status), "CLOCK %s %llu", master() ? "ON" : "OFF",
                 (unsigned long long)utc);
      else strcpy(reply.status, "BUSY");
    } else if (request.command.timed()) {
      if (timed.arm(gate, request.command, utc, millis(),
                    canWrite && uint32_t(millis() - request.sent) < 400, master())) return;
      strcpy(reply.status, "BUSY");
    } else if (request.command.lighting()) {
      timed.forget();
      if (!gate.accept(request.command, utc) || !safe ||
          !lighting.execute(request.command, utc, reply.status, writeLights, inspectLights))
        strcpy(reply.status, "BUSY");
    } else {
      timed.forget();
      const bool canPower = request.command.action == Action::Check || canWrite;
      const auto power = lighting.power(gate, request.command, utc, safe && canPower, master, setMaster);
      const auto status = power == Result::On ? "ON" : power == Result::Off ? "OFF" : "BUSY";
      if (request.command.at && power != Result::Busy)
        snprintf(reply.status, sizeof(reply.status), "RAN %s %llu", status,
                 (unsigned long long)request.command.at);
      else strcpy(reply.status, status);
    }
    publishTimers();
    xQueueOverwrite(replies, &reply);
  }
};
}  // namespace

static McoPower mco_power_client;
REGISTER_USERMOD(mco_power_client);
