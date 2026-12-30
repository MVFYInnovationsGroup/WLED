// SPDX-License-Identifier: EUPL-1.2
#pragma once

#include <esp_random.h>
#include <nvs.h>
#include "Claim.h"

namespace mco_power {

// The board's own credential. It is made on the board, stays in its
// protected settings storage and is only ever sent to the relay over TLS.
// WLED's factory reset formats the filesystem only (set.cpp:691-695), so a
// reset board is still the same board. Erasing the flash makes a new one.
class Identity {
  static constexpr const char* space = "mco_cloud";
public:
  static bool load(char (&token)[44], bool& registered) {
    nvs_handle_t handle;
    token[0] = 0;
    registered = false;
    if (nvs_open(space, NVS_READONLY, &handle) != ESP_OK) return false;
    size_t size = sizeof(token);
    uint8_t on = 0;
    const bool ok = nvs_get_str(handle, "token", token, &size) == ESP_OK && tokenValid(token);
    if (ok && nvs_get_u8(handle, "on", &on) == ESP_OK) registered = on == 1;
    nvs_close(handle);
    if (!ok) token[0] = 0;
    return ok;
  }
  // Call only with the radio on: esp_random is a true random source then.
  static bool create(char (&token)[44]) {
    uint8_t bytes[32];
    esp_fill_random(bytes, sizeof(bytes));
    char made[44], stored[44];
    tokenText(bytes, made);
    memset(bytes, 0, sizeof(bytes));
    nvs_handle_t handle;
    if (nvs_open(space, NVS_READWRITE, &handle) != ESP_OK) return false;
    const bool ok = nvs_set_str(handle, "token", made) == ESP_OK &&
        nvs_set_u8(handle, "on", 0) == ESP_OK && nvs_commit(handle) == ESP_OK;
    nvs_close(handle);
    bool on;
    if (!ok || !load(stored, on) || strcmp(stored, made)) return false;
    memcpy(token, made, sizeof(made));
    return true;
  }
  static bool registered() { return mark(1); }
  // 0 not registered, 1 registered, 2 the relay still has to forget this box.
  static uint8_t stage() {
    nvs_handle_t handle;
    uint8_t on = 0;
    if (nvs_open(space, NVS_READONLY, &handle) != ESP_OK) return 0;
    if (nvs_get_u8(handle, "on", &on) != ESP_OK) on = 0;
    nvs_close(handle);
    return on;
  }
  static bool mark(uint8_t stage) {
    nvs_handle_t handle;
    if (nvs_open(space, NVS_READWRITE, &handle) != ESP_OK) return false;
    const bool ok = nvs_set_u8(handle, "on", stage) == ESP_OK && nvs_commit(handle) == ESP_OK;
    nvs_close(handle);
    return ok;
  }
};

}  // namespace mco_power
