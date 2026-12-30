// SPDX-License-Identifier: EUPL-1.2
#pragma once

// Host-only subset used by NvsTimers. A write can already be visible when
// commit reports failure. No flash initialization or bulk erase is provided.
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using esp_err_t = int;
using nvs_handle_t = uint32_t;
enum nvs_open_mode_t { NVS_READONLY, NVS_READWRITE };
enum : esp_err_t {
  ESP_OK, ESP_FAIL, ESP_ERR_NVS_NOT_INITIALIZED, ESP_ERR_NVS_NOT_FOUND,
  ESP_ERR_NVS_INVALID_LENGTH, ESP_ERR_NVS_NOT_ENOUGH_SPACE
};
struct nvs_stats_t {
  size_t available_entries;
};

namespace fake_nvs {
using Blob = std::vector<uint8_t>;
struct Partition {
  std::map<std::string, Blob> records;
  std::string name;
  size_t available = 192;
  esp_err_t open = ESP_OK, stats = ESP_OK, read = ESP_OK;
  esp_err_t write = ESP_OK, erase = ESP_OK, commit = ESP_OK;
  unsigned statsCalls = 0, writes = 0, erases = 0, commits = 0;
};
inline Partition db;
inline std::string path(nvs_handle_t handle, const char* key) {
  assert(handle == 7 && !db.name.empty());
  return db.name + "/" + key;
}
} // namespace fake_nvs

inline esp_err_t nvs_open(const char* name, nvs_open_mode_t mode, nvs_handle_t* handle) {
  auto& db = fake_nvs::db;
  assert(mode == NVS_READWRITE);
  if (db.open != ESP_OK) return db.open;
  db.name = name;
  *handle = 7;
  return ESP_OK;
}

inline esp_err_t nvs_get_stats(const char* partition, nvs_stats_t* stats) {
  assert(!partition);
  auto& db = fake_nvs::db;
  ++db.statsCalls;
  stats->available_entries = db.available;
  return db.stats;
}

inline esp_err_t nvs_get_blob(nvs_handle_t handle, const char* key, void* dest, size_t* size) {
  auto& db = fake_nvs::db;
  const auto found = db.records.find(fake_nvs::path(handle, key));
  if (db.read != ESP_OK) return db.read;
  if (found == db.records.end()) return ESP_ERR_NVS_NOT_FOUND;
  const auto& value = found->second;
  if (dest && *size < value.size()) return ESP_ERR_NVS_INVALID_LENGTH;
  *size = value.size();
  if (dest && *size) std::memcpy(dest, value.data(), *size);
  return ESP_OK;
}

inline esp_err_t nvs_set_blob(nvs_handle_t handle, const char* key, const void* data, size_t size) {
  auto& db = fake_nvs::db;
  ++db.writes;
  if (db.write != ESP_OK) return db.write;
  const auto* bytes = static_cast<const uint8_t*>(data);
  db.records[fake_nvs::path(handle, key)] = fake_nvs::Blob(bytes, bytes + size);
  return ESP_OK;
}

inline esp_err_t nvs_erase_key(nvs_handle_t handle, const char* key) {
  auto& db = fake_nvs::db;
  ++db.erases;
  if (db.erase != ESP_OK) return db.erase;
  return db.records.erase(fake_nvs::path(handle, key)) ? ESP_OK : ESP_ERR_NVS_NOT_FOUND;
}

inline esp_err_t nvs_commit(nvs_handle_t handle) {
  assert(handle == 7);
  ++fake_nvs::db.commits;
  return fake_nvs::db.commit;
}
