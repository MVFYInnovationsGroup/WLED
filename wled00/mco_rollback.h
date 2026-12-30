// SPDX-License-Identifier: EUPL-1.2
#pragma once

// Only the installer can opt in and pin the last known good application.
// No extra network route for slot switching. Run before WLED starts
// networking or opens the filesystem (54ad04bd wled.cpp:388,494).
#if defined(ESP32) && defined(MCO_PRIOR_DIGEST)
#include <atomic>
#include <stdint.h>
#include <string.h>
#include <nvs.h>
#ifndef MCO_ROLLBACK_HOST
#include <esp_attr.h>
#include <esp_system.h>
#include <esp_mac.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <rom/rtc.h>
#endif

namespace mco_rollback {
enum State : uint32_t { unavailable, trial, passed, inactive };
extern std::atomic<uint32_t> state;

inline void writeInfo(JsonObject root) {
  const auto phase = state.load();
  root["mcoRollback"] = phase == trial ? "trial" : phase == passed ? "passed" :
                        phase == inactive ? "inactive" : "unavailable";
}

#ifdef MCO_ROLLBACK_IMPLEMENTATION
std::atomic<uint32_t> state{unavailable};
static_assert(sizeof(MCO_PRIOR_DIGEST) == 65 && sizeof(MCO_UPDATE_BUILD) == 33 &&
              sizeof(MCO_TRIAL_DEVICE) == 13, "Bad trial identity");

// Use a receipt per OTA slot to avoid rearming on every normal startup.
// A volatile ticket is needed too. Losing it (including on power loss)
// cancels the trial. Never switch based on a stale flash record alone.
struct Ticket {
  char build[33];
  volatile uint32_t count, inverse;
};
RTC_NOINIT_ATTR Ticket ticket;

inline bool matches(const char* hex, const uint8_t* bytes, size_t length) {
  const char* alphabet = "0123456789abcdef";
  for (size_t i = 0; i < length; ++i) {
    if (hex[2*i] != alphabet[bytes[i] >> 4] || hex[2*i+1] != alphabet[bytes[i] & 15]) return false;
  }
  return true;
}

const char* slot = nullptr;
uint32_t start = 0, loops = 0;

inline bool receipt(bool& seen, bool& complete, bool finish = false) {
  if (!slot) return false;
  nvs_handle_t handle;
  if (nvs_open("mco_trial", NVS_READWRITE, &handle) != ESP_OK) return false;
  char id[33] = {};
  size_t size = sizeof(id);
  // Exactly 32 build characters and one completion byte. A receipt
  // consumed before interruption must never look like a healthy startup.
  const auto result = nvs_get_blob(handle, slot, id, &size);
  bool ok = result == ESP_ERR_NVS_NOT_FOUND ||
            (result == ESP_OK && size == sizeof(id) && (id[32] == 0 || id[32] == 1));
  seen = result == ESP_OK && ok && memcmp(id, MCO_UPDATE_BUILD, 32) == 0;
  complete = seen && id[32] == 1;
  if (finish && (!seen || complete)) ok = false;
  if (ok && (!seen || finish)) {
    memcpy(id, MCO_UPDATE_BUILD, 32);
    id[32] = finish ? 1 : 0;
    nvs_stats_t stats{};
    ok = nvs_get_stats(nullptr, &stats) == ESP_OK && stats.available_entries >= 16 &&
         nvs_set_blob(handle, slot, id, sizeof(id)) == ESP_OK &&
         nvs_commit(handle) == ESP_OK;
  }
  nvs_close(handle);
  return ok;
}

inline void begin() {
  const auto why = esp_reset_reason();
  const bool crash = why == ESP_RST_PANIC || why == ESP_RST_INT_WDT ||
                     why == ESP_RST_TASK_WDT || why == ESP_RST_WDT;
  const bool continuing = crash && ticket.count <= 1 && ticket.count == ~ticket.inverse &&
                          memcmp(ticket.build, MCO_UPDATE_BUILD, 33) == 0;
  const uint32_t failures = continuing ? ticket.count + 1 : 0;
  // Invalidate first, including if verification itself fails or resets.
  ticket.inverse = ticket.count;
  // util.cpp:1046-1056 checks both RTC causes because the higher-level
  // reason can misreport a supply drop as a watchdog reset. No flash I/O.
  if (why == ESP_RST_BROWNOUT || rtc_get_reset_reason(0) == RTCWDT_BROWN_OUT_RESET
#if SOC_CPU_CORES_NUM > 1
      || rtc_get_reset_reason(1) == RTCWDT_BROWN_OUT_RESET
#endif
  ) {
    state.store(inactive);
    return;
  }
  state.store(unavailable);
  uint8_t mac[6] = {};
  // Pinned wled.cpp:499-517, json.cpp:933.
  if (esp_read_mac(mac, ESP_MAC_WIFI_STA) != ESP_OK ||
      !matches(MCO_TRIAL_DEVICE, mac, sizeof(mac))) return;
  const auto* running = esp_ota_get_running_partition();
  const auto* selected = esp_ota_get_boot_partition();
  if (!running || !selected || selected->address != running->address) return;
  const bool first = running->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0;
  if (!first && running->subtype != ESP_PARTITION_SUBTYPE_APP_OTA_1) return;
  slot = first ? "slot0" : "slot1";
  bool seen = false, complete = false;
  if (!receipt(seen, complete)) return;
  if (complete) {
    state.store(passed);
    return;
  }
  if (seen && !continuing) {
    state.store(inactive);
    return;
  }
  const auto* previous = esp_ota_get_next_update_partition(running);
  if (!previous || previous->address == running->address || previous->size != running->size ||
      previous->subtype != (first ? ESP_PARTITION_SUBTYPE_APP_OTA_1 :
                                    ESP_PARTITION_SUBTYPE_APP_OTA_0)) return;
  esp_ota_img_states_t priorState;
  const auto status = esp_ota_get_state_partition(previous, &priorState);
  if (status != ESP_OK ||
      (priorState != ESP_OTA_IMG_VALID && priorState != ESP_OTA_IMG_UNDEFINED)) return;
  // ESP-IDF verifies the appended application digest before returning it.
  uint8_t digest[32];
  if (esp_partition_get_sha256(previous, digest) != ESP_OK ||
      !matches(MCO_PRIOR_DIGEST, digest, sizeof(digest))) return;
  // The initial launch never counts a crash from the old application.
  if (seen && failures == 2) {
    if (esp_ota_set_boot_partition(previous) == ESP_OK) esp_restart();
    return;
  }
  memcpy(ticket.build, MCO_UPDATE_BUILD, 33);
  ticket.count = seen ? failures : 0;
  ticket.inverse = ~ticket.count;
  loops = 0;
  state.store(trial);
}

// Completing setup alone isn't enough. Require repeated returns from
// loop() and at least 20 seconds of progress. No network dependency.
inline void beat(uint32_t now) {
  if (state.load() != trial) return;
  if (!loops) start = now;
  if (++loops >= 20 && now - start >= 20000) {
    ticket.inverse = ticket.count;
    bool seen = false, complete = false;
    state.store(receipt(seen, complete, true) ? passed : unavailable);
  }
}
#endif
} // namespace mco_rollback
#endif
