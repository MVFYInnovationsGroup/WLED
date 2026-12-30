// SPDX-License-Identifier: EUPL-1.2
// mco-test: -Iwled00 -isystem wled00/src/dependencies/json
// Host-only test of the same staged header with an independent fake timer.
#include "ArduinoJson-v6.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <functional>
#include <new>

#define ESP32
#define MCO_STALL_RECOVERY
#define MCO_STALL_IMPLEMENTATION
#define MCO_STALL_HOST
#define RTC_NOINIT_ATTR
enum { ESP_OK, ESP_RST_POWERON, ESP_RST_SW, ESP_RST_PANIC, ESP_TIMER_TASK };
struct esp_timer_create_args_t {
  void (*callback)(void*);
  void* arg;
  int dispatch_method;
  const char* name;
};
using esp_timer_handle_t = esp_timer_create_args_t*;

static esp_timer_create_args_t timerArgs;
static int64_t now;
static int reason, fail, created, deleted, restarts;
static bool doReboot, doCloseFile;
int esp_reset_reason() { return reason; }
void esp_restart() { ++restarts; }
void delay(int) { assert(false); }
int64_t esp_timer_get_time() { return now; }
int esp_timer_create(esp_timer_create_args_t* args, esp_timer_handle_t* handle) {
  ++created;
  if (fail == 1) return -1;
  assert(args->dispatch_method == ESP_TIMER_TASK);
  timerArgs = *args;
  *handle = &timerArgs;
  return ESP_OK;
}
int esp_timer_start_periodic(esp_timer_handle_t, uint64_t us) {
  assert(us == 5000000);
  return fail == 2 ? -1 : ESP_OK;
}
void esp_timer_delete(esp_timer_handle_t) { ++deleted; }

#include "mco_stall.h"

namespace stall = mco_stall;
struct Request {
  struct File {
    bool closed = false;
    void close() { closed = true; }
  } _tempFile;
  std::function<void()> disconnect;
  void onDisconnect(std::function<void()> f) { disconnect = f; }
};

// Emulate a fresh CPU boot without erasing RTC no-init memory.
void boot(int reset = ESP_RST_POWERON, int error = 0) {
  new (&stall::signals) stall::Signals();
  new (&stall::monitor) stall::Monitor();
  reason = reset;
  fail = error;
  created = deleted = restarts = 0;
  doReboot = doCloseFile = false;
  now = 0;
  stall::monitor.setup();
  assert(created == 0);
  now += 180 * stall::second;
  stall::monitor.beat();
  assert(created == 1);
}

void step(int seconds, bool moving) {
  for (int i = 0; i < seconds; i += 5) {
    now += stall::period;
    if (moving) stall::monitor.beat();
    timerArgs.callback(timerArgs.arg);
  }
}

void status(const char* expected, bool last = false) {
  StaticJsonDocument<384> doc;
  stall::writeInfo(doc.to<JsonObject>());
  JsonObject rec = doc["mcoRecovery"];
  assert(rec.size() == 3 && rec["v"] == 1);
  assert(!strcmp(rec["state"].as<const char*>(), expected));
  assert(rec["last"].is<bool>() && rec["last"].as<bool>() == last);
}

int main() {
  boot(ESP_RST_POWERON, 1);
  stall::monitor.beat();
  status("unavailable");
  assert(created == 1 && deleted == 0);
  boot(ESP_RST_POWERON, 2);
  status("unavailable");
  assert(deleted == 1);

  boot();
  step(600, false);
  step(55, true);
  status("starting");
  now += 120 * stall::second;  // A delayed ESP timer cannot establish health.
  step(5, true);
  for (int i = 0; i < 20; ++i) timerArgs.callback(timerArgs.arg);
  step(55, true);
  status("starting");
  step(5, true);
  status("armed");
  assert(!restarts && created == 1);

  {
    stall::Guard ota;
    {
      stall::Guard nestedWriter;
      step(240, false);
    }
    status("blocked");
    step(180, false);
  }
  assert(!restarts);
  status("armed");
  {
    stall::FileGuard write;
    doCloseFile = true;
  }
  step(180, false);
  status("blocked");
  {
    stall::FileGuard close;
    doCloseFile = false;
  }
  status("armed");
  stall::setReboot(true);
  assert(doReboot);
  step(240, false);
  status("blocked");
  stall::setReboot(false);
  assert(!doReboot && !restarts);
  {
    Request request;
    stall::protectUpload(&request);
    step(180, false);
    status("blocked");
    request.disconnect();
    assert(request._tempFile.closed);
  }
  status("armed");
  step(115, false);
  assert(!restarts);
  step(5, false);
  assert(restarts == 1);
  step(300, false);
  assert(restarts == 1); // Mock restart returned. The gate stays closed.

  boot(ESP_RST_SW);
  status("latched", true);
  step(1800, false);
  step(895, true);
  assert(!restarts);
  status("latched", true);
  boot(ESP_RST_SW);
  status("latched"); // Lock survived another reset, but cause is consumed.
  step(895, true);
  step(10, false);
  step(895, true);
  status("latched");
  step(5, true);
  status("armed");
  step(120, false);
  assert(restarts == 1);
  boot(ESP_RST_SW);
  step(900, true);
  status("armed", true);
  boot(ESP_RST_SW);
  status("starting");
  step(60, true);
  step(120, false);
  assert(restarts == 1);
  boot(ESP_RST_PANIC);
  status("latched"); // No attribution to a non-software reset.
  boot(ESP_RST_POWERON);
  status("starting");
  stall::marker.lock = stall::signature;
  stall::marker.inverse = 0; // corrupt RTC marker
  stall::marker.cause = stall::cause;
  boot(ESP_RST_SW);
  status("starting");
  puts("ESP32 stall recovery checks passed");
}
