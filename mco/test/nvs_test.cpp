// SPDX-License-Identifier: EUPL-1.2
// mco-test: -Imco/test/fakes
// Host NVS adapter tests. Treat timer images as opaque binary blobs here.
#include "NvsTimers.h"
#include <cassert>

using fake_nvs::Blob;
using fake_nvs::db;
using mco_power::NvsTimers;
using mco_power::TimerImage;

static constexpr auto pending = "mco_timers/pending";
static constexpr size_t reserveEntries = 2 * (2 + (TimerImage::capacity + 31) / 32) + 8;
static const Blob first{0, 255, 1, 0, 2};
static const Blob full(TimerImage::capacity, 0x5a);

static void reset() {
  db = {};
  db.records["wifi/pending"] = {23};
  db.records["mco_timers/other"] = {45};
}

static void unchangedNeighbors() {
  assert(db.records.at("wifi/pending") == Blob{23});
  assert(db.records.at("mco_timers/other") == Blob{45});
  assert(db.records.size() == 2 + db.records.count(pending));
}

static void readBack(NvsTimers& store, const Blob& expected) {
  Blob buffer(TimerImage::capacity, 0);
  size_t size = 0;
  assert(store.load(buffer.data(), buffer.size(), size));
  assert(size == expected.size());
  buffer.resize(size);
  assert(buffer == expected);
  unchangedNeighbors();
}

static void initializationAndCapacity() {
  for (auto error : {ESP_ERR_NVS_NOT_INITIALIZED, ESP_ERR_NVS_NOT_ENOUGH_SPACE}) {
    reset();
    db.open = error;
    NvsTimers store;
    assert(!store.open() && !store.available());
    assert(!db.statsCalls && !db.writes && !db.erases && !db.commits);
    unchangedNeighbors();
  }
  for (bool failStats : {false, true}) {
    reset();
    if (failStats) db.stats = ESP_FAIL;
    else db.available = reserveEntries - 1;
    NvsTimers store;
    assert(store.open() && !store.available());
    readBack(store, {});
    assert(!store.save(first.data(), first.size()));
    assert(!db.writes && !db.commits);
    unchangedNeighbors();
  }
}

static void replaceAndErase() {
  reset();
  db.available = reserveEntries;
  NvsTimers store;
  assert(store.open() && store.available());
  readBack(store, {});
  assert(store.save(first.data(), first.size()));
  assert(db.records.at(pending) == first);
  readBack(store, first);
  assert(store.save(full.data(), full.size()));
  assert(db.writes == 2 && db.commits == 2);
  NvsTimers reopened;
  assert(reopened.open());
  readBack(reopened, full);
  assert(!reopened.save(full.data(), full.size() + 1));
  assert(db.writes == 2 && db.commits == 2);
  readBack(reopened, full);
  assert(reopened.save(nullptr, 0));
  assert(db.erases == 1 && db.commits == 3 && !db.records.count(pending));
  readBack(reopened, {});
  assert(reopened.save(nullptr, 0));
  assert(db.commits == 3);
  unchangedNeighbors();
}

static void preserveExistingUnderPressure() {
  reset();
  db.records[pending] = first;
  NvsTimers store;
  assert(store.open() && store.available());
  readBack(store, first);
  // Another namespace consumes space after the initial availability check.
  db.available = 0;
  assert(!store.save(full.data(), full.size()) && !store.available());
  assert(!db.writes && !db.commits);
  NvsTimers reboot;
  assert(reboot.open() && !reboot.available());
  readBack(reboot, first);
  const Blob smaller{1, 0};
  assert(reboot.save(smaller.data(), smaller.size()));
  assert(!reboot.available());
  readBack(reboot, smaller);
  assert(reboot.save(nullptr, 0));
  assert(db.commits == 2);
  readBack(reboot, {});
}

static void storageErrors() {
  reset();
  NvsTimers store;
  assert(store.open());
  uint8_t byte = 42;
  size_t size = 0;
  db.read = ESP_FAIL;
  assert(!store.load(&byte, 1, size));
  db.read = ESP_OK;
  db.records[pending] = {};
  assert(!store.load(&byte, 1, size));
  db.records[pending] = first;
  assert(!store.load(&byte, 1, size) && byte == 42);
  readBack(store, first);
  db.write = ESP_ERR_NVS_NOT_ENOUGH_SPACE;
  assert(!store.save(full.data(), full.size()) && !store.available());
  db.erase = ESP_FAIL;
  assert(!store.save(nullptr, 0));
  assert(!db.commits);
  readBack(store, first);
  db.write = db.erase = ESP_OK;
  db.commit = ESP_FAIL;
  assert(!store.save(full.data(), full.size()) && !store.available());
  assert(!store.save(nullptr, 0) && !store.available());
  assert(db.commits == 2);
  unchangedNeighbors();
}

int main() {
  initializationAndCapacity();
  replaceAndErase();
  preserveExistingUnderPressure();
  storageErrors();
}
