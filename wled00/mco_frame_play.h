// SPDX-License-Identifier: EUPL-1.2
#pragma once

// Included inside the staged playlist.cpp, immediately before handlePlaylist.
// WLED 54ad04bd playlist.cpp:7-25,45-149 owns all playlist memory. Only
// loadPlaylist / unloadPlaylist may allocate or release it at page handoff.
namespace mco_frame {

inline uint64_t utcTicks() {
  const Toki::Time now = toki.getTime();
  return uint64_t(now.sec) * 10 + now.ms / 100;
}

inline JsonObject readEntry(uint8_t slot) {
  // file.cpp:341-376 can report true on a partial JSON parse. Never use a
  // previous document, and reject overflow and badly shaped objects.
  pDoc->clear();
  if (!readObjectFromFileUsingId(getPresetsFileName(), slot, pDoc) ||
      pDoc->overflowed()) return JsonObject();
  return pDoc->as<JsonObject>();
}

// Canvas names use a two-letter kind, eight-byte owner tag and 20-byte
// content tag. A slot in an unrelated bank must never trigger a page jump.
constexpr unsigned prefixLength = 12;
inline bool named(JsonObject item, const char* owner) {
  const char* name = item["n"];
  return name && std::strlen(name) == 32 && name[0] == 'M' &&
      (name[1] == 'C' || name[1] == 'M') && name[2] == '/' &&
      name[11] == '/' && (!owner || !std::memcmp(owner, name, prefixLength));
}

inline bool pageMatches(JsonObject item, const Plan& plan, uint8_t i, const char* owner) {
  if (item.size() != 2 || !named(item, owner)) return false;
  JsonObject page = item["playlist"];
  JsonArray ids = page["ps"], durations = page["dur"], fades = page["transition"];
  const unsigned n = ids.size();
  if (page.size() != 6 || !n || n > 100 || durations.size() != n ||
      fades.size() != n || (page["repeat"] | -1) != (plan.count > 1 ? 1 : 0) ||
      (page["end"] | -1) != plan.next(i) || (page["r"] | -1) != 0) return false;
  Fingerprint fp;
  for (unsigned j = 0; j < n; ++j) {
    if (!ids[j].is<uint8_t>() || !durations[j].is<uint32_t>() ||
        (fades[j] | -1) != 0 || !fp.add(ids[j], durations[j]) ||
        plan.index(ids[j].as<int>()) >= 0) return false;
  }
  return fp.matches(plan.pages[i]);
}

// 54ad04bd json.cpp:314-360, colors.cpp:564-579. Joined tracks use
// RRGGBBWW literals and contiguous [start, stop, color] runs. A gap would
// keep stale pixels from a different step after skipping ahead or rebooting.
inline bool completeTrack(JsonArray pixels, unsigned length) {
  unsigned cursor = 0, end = 0, indices = 0;
  for (JsonVariant token : pixels) {
    if (token.is<uint16_t>()) {
      const unsigned index = token.as<uint16_t>();
      if (++indices == 1) {
        if (index != cursor) return false;
      } else if (indices == 2 && index > cursor && index <= length) {
        end = index;
      } else return false;
    } else {
      const char* hex = token;
      if (indices == 1 || cursor >= length || !hex || std::strlen(hex) != 8 ||
          std::strspn(hex, "0123456789abcdefABCDEF") != 8) return false;
      cursor = indices ? end : cursor + 1;
      indices = 0;
    }
  }
  return !indices && cursor == length;
}

inline bool validSection(JsonObject segment, bool joined) {
  JsonArray pixels = segment["i"];
  if (!pixels.size() || !segment["id"].is<uint8_t>() ||
      segment["id"].as<unsigned>() >= strip.getSegmentsNum() ||
      !segment["bri"].is<uint8_t>() || !segment["bri"].as<uint8_t>()) return false;
  for (JsonPair pair : segment) {
    const char* key = pair.key().c_str();
    if (strcmp(key, "id") && strcmp(key, "bri") && strcmp(key, "i") &&
        strcmp(key, "cct") && strcmp(key, "col") && strcmp(key, "rev") &&
        strcmp(key, "on")) return false;
  }
  if (!joined) return true;  // Keep prior single-section and matrix encodings.
  JsonArray colors = segment["col"];
  if (!(segment["on"] | false) || !segment["rev"].is<bool>() ||
      (segment.containsKey("cct") && !segment["cct"].is<uint8_t>()) ||
      colors.size() != 3) return false;
  for (JsonArray color : colors) {
    if (color.size() != 4) return false;
    for (JsonVariant channel : color) if (!channel.is<uint8_t>()) return false;
  }

  // Validate against the current layout. On boot WLED recreates sections
  // before recalling the preset (wled.cpp:662-696, FX_fcn.cpp:2195-2267).
  const unsigned id = segment["id"];
  const auto& target = strip.getSegment(id);
  if (!target.isActive() || target.grouping != 1 || target.spacing ||
      target.offset || target.mirror || target.blendMode) return false;
  for (unsigned i = 0; i < strip.getSegmentsNum(); ++i) {
    const auto& other = strip.getSegment(i);
    if (i != id && other.isActive() && other.stop > target.start &&
        other.start < target.stop) return false;
  }
  return completeTrack(pixels, target.length());
}

// Keep the exact set of section IDs across timed page changes, without
// retaining pointers into WLED's reusable JSON document.
struct Targets {
  uint32_t ids[8]{};
  bool known = false;
};

// 54ad04bd json.cpp:70-87,462-490. Validate the entire ordered frame
// before one deserializeState call under one render suspension. Never
// partially update earlier sections when a later command is invalid.
inline bool canvasMatches(JsonObject item, const char* owner, Targets& targets) {
  if (item.size() != 3 || !named(item, owner)) return false;
  JsonObject sync = item["udpn"];
  JsonArray segments = item["seg"];
  const bool joined = segments.size() > 1;
  if (sync.size() != 1 || !(sync["nn"] | false) || !segments.size() ||
      segments.size() > strip.getSegmentsNum() ||
      (joined && (owner[1] != 'C' || strip.isMatrix))) return false;
  uint32_t ids[8]{};
  int previous = -1;
  for (JsonObject segment : segments) {
    if (!validSection(segment, joined)) return false;
    const int id = segment["id"];
    if (id <= previous) return false;
    ids[id >> 5] |= 1U << (id & 31);
    previous = id;
  }
  if (targets.known) return !std::memcmp(targets.ids, ids, sizeof(ids));
  std::memcpy(targets.ids, ids, sizeof(ids));
  targets.known = true;
  return true;
}

inline bool ready() {
  return eligible(synced(), bri != 0, nightlightActive, realtimeMode != 0,
                  parentPlaylistPresetId != 0 || parentPlaylistIndex >= 0,
                  doAdvancePlaylist);
}

inline bool play(unsigned long& cycledAt) {
  Config& cfg = settings();
  static bool refresh = false;
  if (!cfg.includes(currentPlaylist)) {
    cfg.hold.release();
    cfg.pending.store(false);
    cfg.painted.store(0);
    return false;
  }
  if (!ready()) {
    // A power-on thaws all segments (54ad04bd json.cpp:390-397). Restore
    // the current frame even if the UTC step didn't change while dark.
    refresh = true;
    cfg.hold.release();
    cfg.pending.store(false);
    cfg.painted.store(0);
    return false;
  }

  // Fast path between 100 ms boundaries. All file, plan and entry reads
  // below are serialized with web commands and config writes by the same
  // guard as WLED's normal preset reader (util.cpp:288-331). A scheduling
  // delay selects the current UTC position, never all missed frames.
  static uint64_t checkedAt = UINT64_MAX;
  static int16_t checkedPage = -1;
  static uint32_t generation = 0;
  static char owner[prefixLength];
  static Targets targets;
  if (!refresh && !cfg.hold.changed.load() && !cfg.pending.load() &&
      playlistIndex >= 0 && currentPlaylist == checkedPage &&
      checkedAt == utcTicks()) return true;
  JSONBufferGuard guard(JSON_LOCK_PRESET_LOAD);
  if (!guard) return true;
  const bool query = cfg.pending.exchange(false);
  cfg.hold.changed.store(false);
  if (!ready() || !playlistEntries) return false;
  const Plan& plan = cfg.plan;
  const int active = plan.index(currentPlaylist);
  if (active < 0) return false;
  if (checkedPage != currentPlaylist || generation != cfg.generation || playlistIndex < 0) {
    // An external playlist restart begins live. Internal page handoffs
    // complete below without passing this branch.
    cfg.hold.release();
    checkedPage = -1;
    cfg.painted.store(0);
    const JsonObject row = readEntry(currentPlaylist);
    if (!plan.valid(active, playlistEntries, playlistLen, playlistRepeat,
                    playlistEndPreset, playlistOptions) ||
        !pageMatches(row, plan, active, nullptr)) return false;
    std::memcpy(owner, row["n"].as<const char*>(), prefixLength);
    generation = cfg.generation;
    targets.known = false;
    // A local playlist may already have this index when the clock takes
    // over. Validate and paint it once before allowing cached holds.
    refresh = true;
  }

  // Reuse the normal WLED NTP client, including its own rate limits and
  // DNS retry handling (ntp.cpp:197–252, interval staged to 600 seconds).
  // This does not pretend a reply arrived, or replay missed steps.
  if (query && ntpConnected && !doReboot && uptimeSeconds() - cfg.requestedAt.load() <= 5) {
    ntpLastSyncTime = millis() - 600001UL;
  }
  const uint64_t now = utcTicks();
  const Position pos = cfg.position(now);
  if (pos.page >= plan.count) return false;
  if (pos.page != active) {
    const uint8_t slot = plan.pages[pos.page].slot;
    const JsonObject row = readEntry(slot);
    if (!pageMatches(row, plan, pos.page, owner)) {
      // Another editor changed the target. Never run its new commands.
      unloadPlaylist();
      return true;
    }
    // A verified page contains only playlist data. Load it in the same
    // lock instead of queuing an unchecked preset or nesting a playlist.
    unloadPlaylist();
    if (loadPlaylist(row["playlist"], slot) != slot ||
        !plan.valid(pos.page, playlistEntries, playlistLen, playlistRepeat,
                    playlistEndPreset, playlistOptions)) {
      unloadPlaylist();
      return true;
    }
  }

  checkedAt = now;
  checkedPage = currentPlaylist;
  const int step = stepAt(playlistEntries, playlistLen, pos.tick);
  if (step < 0) {
    unloadPlaylist();
    return true;
  }
  if (!refresh && playlistIndex == step) return true;

  const uint8_t slot = playlistEntries[step].preset;
  JsonObject frame = readEntry(slot);
  if (!canvasMatches(frame, owner, targets)) {
    unloadPlaylist();
    return true;
  }
  // Rejoin on the next tick if flash access crossed a boundary. Do not
  // dispatch a stale image. Manual commands, Off and live input win.
  if (!ready() || currentPlaylist != checkedPage || !playlistEntries) return true;
  const Position latest = cfg.position(utcTicks());
  if (latest.page != pos.page || stepAt(playlistEntries, playlistLen, latest.tick) != step) {
    return true;
  }
  refresh = false;
  playlistIndex = step;
  playlistRepeat = plan.count > 1 ? 1 : 0;
  playlistEntryDur = playlistEntries[step].dur;
  cycledAt = millis();
  // As in presets.cpp:196-214 and json.cpp:314-360, apply the exact saved
  // pixels using the normal segment deserializer. No UDP notifications.
  jsonTransitionOnce = true;
  strip.setTransition(0);
  deserializeState(frame, CALL_MODE_NO_NOTIFY, slot);
  currentPreset = slot;
  stateUpdated(CALL_MODE_NO_NOTIFY);
  cfg.painted.store((uint32_t(currentPlaylist) << 16) | (uint32_t(step) << 8) | slot);
  updateInterfaces(CALL_MODE_NO_NOTIFY);
  return true;
}

} // namespace mco_frame
