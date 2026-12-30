// SPDX-License-Identifier: EUPL-1.2
// mco-test: -Iwled00 -Imco/test/fakes
// Simulate reset reasons, two application slots and flash without ESP hardware.
#include <cassert>
#include <cstring>
#include <string>
#include <nvs.h>
#define MCO_PRIOR_DIGEST "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define MCO_UPDATE_BUILD "0123456789abcdef0123456789abcdef"
#define MCO_TRIAL_DEVICE "020000000001"
#define MCO_ROLLBACK_HOST
#define MCO_ROLLBACK_IMPLEMENTATION
#define ESP32
#define RTC_NOINIT_ATTR
#define SOC_CPU_CORES_NUM 2
static int brownout = -1;
constexpr int RTCWDT_BROWN_OUT_RESET = 15;
int rtc_get_reset_reason(int core) {return core == brownout ? RTCWDT_BROWN_OUT_RESET : 0;}
struct JsonObject {
  std::string& value;
  std::string& operator[](const char* key) {
    assert(!strcmp(key, "mcoRollback"));
    return value;
  }
};
enum { ESP_MAC_WIFI_STA, ESP_RST_SW, ESP_RST_PANIC, ESP_RST_WDT, ESP_RST_TASK_WDT,
       ESP_RST_INT_WDT, ESP_RST_POWERON, ESP_RST_BROWNOUT };
enum esp_ota_img_states_t {ESP_OTA_IMG_VALID, ESP_OTA_IMG_UNDEFINED, ESP_OTA_IMG_INVALID};
enum {ESP_PARTITION_SUBTYPE_APP_OTA_0, ESP_PARTITION_SUBTYPE_APP_OTA_1};
struct Slot {int address, size, subtype;};
static Slot current{1, 2, 0}, previous{3, 2, 1};
static int reason, switches, reboots, selected, sha, mac, setResult;
static esp_ota_img_states_t prior;
int esp_reset_reason() { return reason; }
int esp_read_mac(uint8_t* out, int) { out[0] = 2; out[5] = mac; return ESP_OK; }
void nvs_close(nvs_handle_t) {}
const Slot* esp_ota_get_running_partition() { return &current; }
const Slot* esp_ota_get_boot_partition() { return selected ? &previous : &current; }
const Slot* esp_ota_get_next_update_partition(const Slot* s) { assert(s == &current); return &previous; }
int esp_ota_get_state_partition(const Slot*, esp_ota_img_states_t* s) { *s = prior; return ESP_OK; }
int esp_partition_get_sha256(const Slot* s, uint8_t* d) {
  assert(s == &previous); memset(d, sha, 32); return ESP_OK;
}
int esp_ota_set_boot_partition(const Slot* s) {
  assert(s == &previous); ++switches; return setResult;
}
void esp_restart() { ++reboots; }
#include "mco_rollback.h"

using namespace mco_rollback;
using fake_nvs::db;
static void reset() {
  db = {}; reason = ESP_RST_SW; switches = reboots = selected = 0;
  mac = 1; sha = 0xaa; previous = {3, 2, 1}; current = {1, 2, 0};
  prior = ESP_OTA_IMG_UNDEFINED; setResult = ESP_OK;
  ticket.count = ticket.inverse = 0;
}
static void boot(int why, const char* expected) {
  reason = why;
  begin();
  std::string value;
  writeInfo({value});
  assert(value == expected);
}
int main() {
  for (int which = 0; which < 2; ++which) {
    reset();
    if (which) { current.subtype = 1; previous.subtype = 0; prior = ESP_OTA_IMG_VALID; }
    boot(ESP_RST_PANIC, "trial"); // First launch is never itself a failure.
    boot(ESP_RST_TASK_WDT, "trial");
    assert(switches == 0);
    boot(ESP_RST_INT_WDT, "unavailable");
    assert(switches == 1 && reboots == 1);
    boot(ESP_RST_PANIC, "inactive");
    assert(db.writes == 1 && switches == 1);
  }
  for (const auto why : {ESP_RST_SW, ESP_RST_BROWNOUT, ESP_RST_POWERON}) {
    reset();
    boot(ESP_RST_SW, "trial"); boot(ESP_RST_PANIC, "trial");
    boot(why, "inactive"); boot(ESP_RST_WDT, "inactive");
    assert(!switches);
  }
  for (int core : {0, 1}) {
    reset();
    boot(ESP_RST_SW, "trial"); boot(ESP_RST_PANIC, "trial");
    brownout = core;
    boot(ESP_RST_WDT, "inactive");
    brownout = -1;
    boot(ESP_RST_WDT, "inactive");
    assert(!switches);
  }
  for (int failure = 0; failure < 12; ++failure) {
    reset();
    boot(ESP_RST_SW, "trial"); boot(ESP_RST_PANIC, "trial");
    switch (failure) {
      case 0: sha = 0xab; break;
      case 1: mac = 3; break;
      case 2: selected = 1; break;
      case 3: prior = ESP_OTA_IMG_INVALID; break;
      case 4: previous.address = current.address; break;
      case 5: previous.subtype = 0; break;
      case 6: db.open = ESP_FAIL; break;
      case 7: db.read = ESP_FAIL; break;
      case 8: previous.size = 7; break;
      case 9: current.subtype = 3; break;
      case 10: db.records["mco_trial/slot0"] = {1}; break;
      case 11: setResult = ESP_FAIL; break;
    }
    boot(ESP_RST_WDT, "unavailable");
    assert(!reboots && switches == (failure == 11));
  }
  for (int failure = 0; failure < 3; ++failure) {
    reset();
    if (!failure) db.commit = ESP_FAIL;
    if (failure == 1) db.write = ESP_FAIL;
    if (failure == 2) db.available = 0;
    boot(ESP_RST_SW, "unavailable");
    boot(ESP_RST_WDT, failure == 0 ? "inactive" : "unavailable");
    assert(!switches);
  }
  reset();
  boot(ESP_RST_SW, "trial"); ticket.build[0] = 'x';
  boot(ESP_RST_WDT, "inactive");
  reset();
  boot(ESP_RST_SW, "trial");
  for (uint32_t i = 0; i < 20; ++i) beat(i * 1000);
  assert(state.load() == trial);
  beat(20000);
  assert(state.load() == passed);
  boot(ESP_RST_PANIC, "passed"); boot(ESP_RST_PANIC, "passed");
  assert(!switches && db.writes == 2);
  reset();
  boot(ESP_RST_SW, "trial");
  db.write = ESP_FAIL;
  for (uint32_t i = 0; i <= 20; ++i) beat(i * 1000);
  assert(state.load() == unavailable);
  boot(ESP_RST_PANIC, "inactive");
  assert(!switches);
}
