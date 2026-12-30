// SPDX-License-Identifier: EUPL-1.2
#pragma once

#include <nvs.h>
#include "TimerStorage.h"

namespace mco_power {

// ESP-IDF 5.5 nvs.h:314–346,450–501,526–577,595–636. Use the already
// initialized default partition. Never initialize, erase or compact another
// component's data when capacity or initialization is unavailable.
class NvsTimers final : public TimerStorage {
  nvs_handle_t handle = 0;
  size_t previous = 0;
  bool room = false;

  static bool reserve() {
    nvs_stats_t stats{};
    // A blob costs two entries plus one per 32 bytes. Leave space for
    // another replacement and for other users of the shared partition.
    constexpr size_t entries = 2 + (TimerImage::capacity + 31) / 32;
    return nvs_get_stats(nullptr, &stats) == ESP_OK && stats.available_entries >= 2*entries + 8;
  }

public:
  bool open() {
    if (nvs_open("mco_timers", NVS_READWRITE, &handle) != ESP_OK) return false;
    room = reserve();
    return true;
  }
  bool available() const override { return room; }
  bool load(void* data, size_t capacity, size_t& size) override {
    size = capacity;
    const auto result = nvs_get_blob(handle, "pending", data, &size);
    if (result == ESP_ERR_NVS_NOT_FOUND) size = 0;
    else if (result != ESP_OK || !size || size > capacity) return false;
    previous = size;
    return true;
  }
  bool save(const void* data, size_t size) override {
    if (size > TimerImage::capacity) return false;
    if (size > previous && !reserve()) { room = false; return false; }
    const auto result = size ? nvs_set_blob(handle, "pending", data, size) :
                               nvs_erase_key(handle, "pending");
    if (!size && result == ESP_ERR_NVS_NOT_FOUND) return true;
    const bool committed = result == ESP_OK && nvs_commit(handle) == ESP_OK;
    room = committed && reserve();
    return committed;
  }
};

} // namespace mco_power
