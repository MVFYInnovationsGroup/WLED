// SPDX-License-Identifier: EUPL-1.2
#pragma once

// Staged ESP32 builds only. Independent of WLED's task watchdog, and of
// the network clock used by shared frame playback.
#if defined(ESP32) && defined(MCO_STALL_RECOVERY)
#include <atomic>
#include <stdint.h>
#ifndef MCO_STALL_HOST
#include <esp_attr.h>
#include <esp_system.h>
#include <esp_timer.h>
#endif

namespace mco_stall {
using Word = std::atomic<uint32_t>;
enum State : uint32_t { starting, armed, latched, unavailable };
constexpr uint32_t resetting = UINT32_MAX;

struct Signals {
  Word holds{0}, beats{0}, pendingClose{0}, pendingReset{0}, state{starting};
  bool last = false;  // Set once in setup, before network initialization.

  bool pending() const { return pendingClose.load() || pendingReset.load(); }
};
extern Signals signals;

// Writers can overlap, but cannot start after the timer claims a restart.
// Only writers can wait, and only if restart has already been committed.
struct Guard {
  Guard() {
    uint32_t count = signals.holds.load();
    for (;;) {
      if (count == resetting) {
        delay(1);
        count = signals.holds.load();
      } else if (signals.holds.compare_exchange_weak(count, count + 1)) {
        return;
      }
    }
  }
  Guard(const Guard&) : Guard() {} // request disconnect handler copies
  Guard& operator=(const Guard&) = delete;
  ~Guard() { signals.holds.fetch_sub(1); }
};

// WLED keeps a preset file open after writeObjectToFile() returns. Mirror
// its pending flag while still guarded, including early returns and close.
struct FileGuard : Guard {
  ~FileGuard() { signals.pendingClose.store(doCloseFile); }
};

inline void setReboot(bool value) {
  Guard guard;
  doReboot = value;
  signals.pendingReset.store(value);
}

// Keep the upload protected across chunks, including the disconnect path.
// Only the file upload handler uses this callback, never OTA requests.
template<typename Request> void protectUpload(Request* request) {
  Guard hold;
  request->onDisconnect([hold, request]() {
    (void)hold;
    request->_tempFile.close();
  });
}

inline void writeInfo(JsonObject root) {
  const uint32_t state = signals.state.load();
  const bool blocked = signals.holds.load() || signals.pending();
  JsonObject info = root.createNestedObject("mcoRecovery");
  info["v"] = 1;
  info["last"] = signals.last;
  info["state"] = state == unavailable ? "unavailable" :
                  state == latched ? "latched" :
                  blocked ? "blocked" : state == armed ? "armed" : "starting";
}

#ifdef MCO_STALL_IMPLEMENTATION
Signals signals;

// A pending marker records the cause for one boot. The independent lock
// remains valid across subsequent software resets, even if setup stalls.
struct Marker { uint32_t lock, inverse, cause; };
RTC_NOINIT_ATTR volatile Marker marker;
constexpr uint32_t signature = 0x4D434F53u;
constexpr uint32_t cause = 0x5354414Cu;
constexpr int64_t second = 1000000;
constexpr int64_t period = 5 * second;

struct Monitor {
  // After the first completed loop these fields belong to ESP_TIMER_TASK.
  int64_t observed = 0, progress = 0, healthy = 0;
  uint32_t previous = 0;
  bool started = false;

  void setup() {
    const auto reason = esp_reset_reason();
    const bool locked = marker.lock == signature && marker.inverse == ~signature &&
                        reason != ESP_RST_POWERON;
    signals.last = locked && marker.cause == cause && reason == ESP_RST_SW;
    marker.cause = 0;
    if (locked) signals.state.store(latched);
    else marker.lock = 0;
  }

  void sample(int64_t now) {
    // Do not count a backlog of delayed timer callbacks as healthy samples.
    if (now - observed < period / 2) return;
    const bool timely = now - observed <= 2 * period;
    observed = now;
    const uint32_t beats = signals.beats.load();
    const bool moved = beats != previous;
    previous = beats;
    const bool busy = signals.holds.load() || signals.pending();
    if (moved || busy) progress = now;
    if (!moved || !timely || busy) healthy = now;

    const uint32_t state = signals.state.load();
    if (state == latched) {
      if (now - healthy >= 900 * second) {
        marker.lock = 0;
        signals.state.store(armed);
      }
      return;
    }
    if (state == starting) {
      if (now - healthy >= 60 * second) signals.state.store(armed);
      return;
    }
    if (state != armed || now - progress < 120 * second) return;

    uint32_t empty = 0;
    if (!signals.holds.compare_exchange_strong(empty, resetting)) return;
    if (signals.pending() || signals.beats.load() != beats) {
      signals.holds.store(0);
      progress = now;
      return;
    }
    marker.inverse = ~signature;
    marker.lock = signature;
    marker.cause = cause;
    esp_restart();
  }

  static void tick(void* context) {
    static_cast<Monitor*>(context)->sample(esp_timer_get_time());
  }

  void beat() {
    signals.beats.fetch_add(1);
    if (started) return;
    started = true;
    previous = signals.beats.load();
    observed = progress = healthy = esp_timer_get_time();
    esp_timer_create_args_t args{};
    args.callback = tick;
    args.arg = this;
    args.dispatch_method = ESP_TIMER_TASK;
    args.name = "mco_stall";
    esp_timer_handle_t timer = nullptr;
    if (esp_timer_create(&args, &timer) != ESP_OK) {
      signals.state.store(unavailable);
    } else if (esp_timer_start_periodic(timer, period) != ESP_OK) {
      esp_timer_delete(timer);
      signals.state.store(unavailable);
    }
  }
};
Monitor monitor;
#endif
} // namespace mco_stall
#endif
