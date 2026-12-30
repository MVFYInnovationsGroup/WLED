// SPDX-License-Identifier: EUPL-1.2
// mco-test: -lcrypto
// The security floor: an image that has proven healthy raises it, a crash
// before that leaves it, and an older image that WLED's boot-loop handling
// returns to answers "update needed" until a release at the floor is on.
#include "box_rig.h"
#include "SecurityFloor.h"

namespace {

// What NVS keeps under the floor's key between boots.
struct FloorFlash {
  FloorRecord kept{};
  bool written = false, broken = false, full = false;
  int saves = 0;
  Load load(FloorRecord& out) {
    if (broken) return Load::Failed;
    if (!written) return Load::Empty;
    out = kept;
    return Load::Found;
  }
  bool save(const FloorRecord& r) {
    ++saves;
    if (full) return false;
    kept = r;
    written = true;
    return true;
  }
};
using Floor = SecurityFloor<FloorFlash>;

constexpr uint32_t healthy = 600000;

// A boot of an image with this security version that proves healthy.
void bootHealthy(FloorFlash& flash, uint32_t security) {
  Floor floor(flash, security);
  floor.healthy(healthy, 1);
}

// The floor's record as an image stores it.
FloorRecord record(uint32_t value) {
  FloorRecord r{0x3146434d, value, 0}; // MCF1
  r.sum = Floor::checksum(r);
  return r;
}

void floor_written_only_after_health() {
  FloorFlash flash;
  Floor floor(flash, 3);
  CHECK(floor.effective() == 3 && !floor.below());
  // Ten minutes of uptime and one completed session, both.
  floor.healthy(healthy - 1, 1);
  floor.healthy(healthy, 0);
  floor.healthy(healthy * 6, 0);
  CHECK(flash.saves == 0);
  floor.healthy(healthy, 1);
  CHECK(flash.saves == 1 && flash.written && flash.kept.floor == 3 && flash.kept.sum == Floor::checksum(flash.kept));
  CHECK(floor.effective() == 3 && !floor.below());
  // The next boot of the same image finds it.
  Floor next(flash, 3);
  CHECK(next.effective() == 3 && !next.below());
}

void crash_before_health_leaves_floor() {
  FloorFlash flash;
  bootHealthy(flash, 3);
  CHECK(flash.kept.floor == 3);
  // A security-4 update crashes before it proves healthy, every time.
  for (uint32_t uptime : {1000u, 300000u, healthy - 1}) {
    Floor update(flash, 4);
    CHECK(update.effective() == 4 && !update.below());
    update.healthy(uptime, 5);
  }
  CHECK(flash.saves == 1 && flash.kept.floor == 3);
  // WLED's boot-loop swap returns to the security-3 image: that rollback is
  // legitimate, and the box runs as before.
  Floor back(flash, 3);
  CHECK(back.effective() == 3 && !back.below());
  // Once the update has proven healthy, the same swap lands below the floor.
  bootHealthy(flash, 4);
  CHECK(flash.kept.floor == 4);
  Floor later(flash, 3);
  CHECK(later.effective() == 4 && later.below());
}

void rollback_below_floor_is_update_needed() {
  FloorFlash flash;
  flash.kept = record(4);
  flash.written = true;
  Floor floor(flash, 3);
  CHECK(floor.below() && floor.effective() == 4);
  // An image below the floor never writes it, however long it runs.
  floor.healthy(healthy * 10, 9);
  CHECK(flash.saves == 0 && flash.kept.floor == 4);

  // The box as secureRun builds it from the floor.
  Rig rig(floor.effective(), floor.below());
  Pair primary, wife, stranger;
  CHECK(rig.roster.begin(true, 0) && rig.roster.arm(primary.pub, rig.now.uptime) == Change::Done && rig.roster.begin(true, 0) &&
        rig.roster.claim(primary.pub, "Owner", 5, 1, rig.now.uptime) == Change::Done);
  CHECK(rig.roster.add(wife.pub, "Wife", 4, false, 1) == Change::Done);
  Link owner(rig, primary);
  CHECK(owner.alive && owner.phone.status == uint8_t(Access::Owner));
  const std::string key((const char*)wife.pub, 32);
  uint8_t code[32] = {1};
  const std::string invitation = std::string(1, 0) + std::string((const char*)code, 32) + "Guest";
  // Every command but release-check, install, phones and leave: 426, and nothing changes.
  const int saves = rig.flash.saves;
  CHECK(owner.ask("MCO", "remove", key) == 426 && rig.roster.find(wife.pub));
  CHECK(owner.ask("MCO", "invite", invitation) == 426 && !Link(rig, stranger, code).alive);
  CHECK(owner.ask("MCO", "uninvite") == 426);
  CHECK(owner.ask("MCO", "cloud") == 426 && owner.ask("MCO", "cloud", std::string(1, 1)) == 426 && !rig.policy.online);
  CHECK(owner.ask("MCO", "apps", std::string(1, 1)) == 426 && !rig.policy.on);
  CHECK(owner.ask("MCO", "release") == 426 && rig.roster.count() == 2);
  CHECK(owner.ask("MCO", "nonsense") == 426);
  {
    Link s(rig, stranger);
    CHECK(s.ask("MCO", "arm") == 426 && s.ask("MCO", "claim", "Thief") == 426);
  }
  CHECK(rig.flash.saves == saves && owner.alive);
  // The lights keep running: WLED's own requests still pass.
  CHECK(owner.ask("GET", "/json/state") == 200 && owner.ask("POST", "/json/state", "{\"on\":true}") == 200);
  // What it may still do: list the phones, and a phone may leave.
  CHECK(owner.ask("MCO", "phones") == 200 && owner.body.find("\"name\":\"Wife\"") != std::string::npos);
  const std::string image(2000, 'i');
  // What a command it keeps refuses stays refused: the gate lets those
  // through to the box's own checks, it never answers them itself.
  {
    Link s(rig, stranger);
    CHECK(s.ask("MCO", "phones") == 403 && s.ask("MCO", "leave") == 403);
    CHECK(s.ask("MCO", "release-check", rig.main.release(image, "esp32dev_8M", 4)) == 403);
  }
  {
    Link w(rig, wife);
    CHECK(w.ask("MCO", "release-check", rig.main.release(image, "esp32dev_8M", 4)) == 403);
    CHECK(w.ask("MCO", "release-check", rig.main.release(image, "esp32dev_8M", 3)) == 403);
    CHECK(w.ask("MCO", "update", image) == 403 && rig.slot.next.empty());
    CHECK(rig.flash.saves == saves);
    CHECK(w.ask("MCO", "phones") == 200 && w.ask("MCO", "leave") == 200 && !rig.roster.find(wife.pub));
  }
  // And update: a release below the floor is older, one at the floor installs.
  CHECK(owner.ask("MCO", "release-check", rig.main.release(image, "esp32dev_8M", 3)) == 426);
  CHECK(owner.ask("MCO", "release-check", rig.main.release(image, "esp32dev_8M", 4)) == 200);
  CHECK(owner.ask("MCO", "update", image) == 200 && rig.slot.next == image);

  // The same box at or above its floor obeys as before.
  Rig same(4, false);
  CHECK(same.roster.begin(true, 0) && same.roster.arm(primary.pub, same.now.uptime) == Change::Done && same.roster.begin(true, 0) &&
        same.roster.claim(primary.pub, "Owner", 5, 1, same.now.uptime) == Change::Done);
  CHECK(same.roster.add(wife.pub, "Wife", 4, false, 1) == Change::Done);
  Link again(same, primary);
  CHECK(again.ask("MCO", "remove", key) == 200 && !same.roster.find(wife.pub));
  CHECK(again.ask("MCO", "apps", std::string(1, 1)) == 200 && same.policy.on);
}

void review_compares_against_floor() {
  FloorFlash flash;
  flash.kept = record(4);
  flash.written = true;
  Slot slot;
  Signer main, spare;
  uint8_t keys[2][65], phone[32] = {9};
  memcpy(keys[0], main.pub, 65);
  memcpy(keys[1], spare.pub, 65);
  const std::string image(2000, 'i');
  const auto review = [&](uint32_t compiled, uint32_t release) {
    Floor floor(flash, compiled);
    SignedUpdate<C, Slot> update(slot, UpdateRules{"esp32dev_8M", floor.effective(), keys, 100000, homeServer.hash});
    const std::string header = main.release(image, "esp32dev_8M", release);
    return update.review((const uint8_t*)header.data(), header.size(), phone, 1000, false);
  };
  // A security-3 image on a floor of 4: a security-3 release is older.
  CHECK(review(3, 3) == Release::Older && review(3, 4) == Release::Good && review(3, 5) == Release::Good);
  // An image above the floor compares against itself.
  CHECK(review(5, 4) == Release::Older && review(5, 5) == Release::Good);
  // Without a floor, the image is the floor.
  flash.written = false;
  CHECK(review(3, 2) == Release::Older && review(3, 3) == Release::Good);
}

void damaged_floor_reads_as_none() {
  FloorRecord erased;
  memset(&erased, 0xff, sizeof(erased));
  FloorRecord wrongMagic = record(9);
  wrongMagic.magic ^= 1;
  wrongMagic.sum = Floor::checksum(wrongMagic);
  FloorRecord wrongSum = record(9);
  wrongSum.sum ^= 1;
  FloorRecord allOnes = record(0xffffffff);
  allOnes.sum ^= 0x10000;
  for (const FloorRecord& damaged : {erased, wrongMagic, wrongSum, allOnes}) {
    FloorFlash flash;
    flash.kept = damaged;
    flash.written = true;
    Floor floor(flash, 3);
    CHECK(floor.effective() == 3 && !floor.below());
    // A healthy image replaces the damage with its own floor.
    floor.healthy(healthy, 1);
    CHECK(flash.saves == 1 && flash.kept.floor == 3 && flash.kept.sum == Floor::checksum(flash.kept));
  }
  // Unreadable is not the same as damaged: what is there may be a higher
  // floor, so it reads as none and is never written over.
  FloorFlash flash;
  flash.kept = record(7);
  flash.written = flash.broken = true;
  Floor floor(flash, 3);
  CHECK(floor.effective() == 3 && !floor.below());
  floor.healthy(healthy, 1);
  CHECK(flash.saves == 0);
}

void healthy_twice_writes_once() {
  FloorFlash flash;
  Floor floor(flash, 3);
  floor.healthy(healthy, 1);
  floor.healthy(healthy + 1000, 2);
  floor.healthy(healthy * 2, 3);
  CHECK(flash.saves == 1);
  // A later boot of the same image has nothing to raise, so writes nothing.
  Floor next(flash, 3);
  next.healthy(healthy, 1);
  CHECK(flash.saves == 1);
  // A newer image raises it, and never lowers it after.
  bootHealthy(flash, 5);
  CHECK(flash.saves == 2 && flash.kept.floor == 5);
}

void write_failure_retries_next_boot() {
  FloorFlash flash;
  flash.kept = record(3);
  flash.written = true;
  flash.full = true;
  Floor floor(flash, 4);
  floor.healthy(healthy, 1);
  CHECK(flash.saves == 1 && flash.kept.floor == 3 && floor.effective() == 4 && !floor.below());
  // Once a boot: not again until the next.
  floor.healthy(healthy * 2, 2);
  CHECK(flash.saves == 1);
  flash.full = false;
  bootHealthy(flash, 4);
  CHECK(flash.saves == 2 && flash.kept.floor == 4);
}

// What secureRun asks before it settles the other OTA slot (OtherSlot.h):
// whether this image has proven healthy this boot, after the floor's own step.
void healthy_says_when_this_image_has_proven_itself() {
  FloorFlash flash;
  Floor floor(flash, 3);
  CHECK(!floor.healthy(healthy - 1, 1) && !floor.healthy(healthy, 0));
  CHECK(floor.healthy(healthy, 1) && flash.saves == 1);
  // From then on, for the rest of the boot, with no second write.
  CHECK(floor.healthy(healthy + 1, 0) && floor.healthy(healthy * 3, 2) && flash.saves == 1);
  // A later boot that only confirms the floor has proven itself too.
  Floor next(flash, 3);
  CHECK(next.healthy(healthy, 1) && flash.saves == 1);
  // A write that fails, or a floor the store cannot read, does not change
  // what the image proved: the floor waits for the next boot, the slot not.
  FloorFlash full;
  full.full = true;
  Floor unwritten(full, 4);
  CHECK(unwritten.healthy(healthy, 1) && !full.written);
  FloorFlash broken;
  broken.broken = true;
  Floor unread(broken, 4);
  CHECK(unread.healthy(healthy, 1) && broken.saves == 0);
  // An image below the floor proves nothing, however long it runs.
  FloorFlash raised;
  raised.kept = record(5);
  raised.written = true;
  Floor below(raised, 4);
  CHECK(!below.healthy(healthy * 10, 9) && raised.saves == 0);
}

// The health signal's session: a handshake, then one request answered. Both
// the home port and the relay hand each request to SecureBox::serve.
void sessions_done_counts_answered_sessions() {
  Rig rig;
  Pair primary, stranger;
  CHECK(rig.roster.begin(true, 0) && rig.roster.arm(primary.pub, rig.now.uptime) == Change::Done && rig.roster.begin(true, 0) &&
        rig.roster.claim(primary.pub, "Owner", 5, 1, rig.now.uptime) == Change::Done);
  CHECK(rig.box.sessionsDone() == 0);
  {
    // A handshake alone is not a session done.
    Link l(rig, primary);
    CHECK(l.alive && rig.box.sessionsDone() == 0);
    // Nor is a request the box could not read.
    CHECK(l.raw(l.phone.record("GET", true)) == 0 && !l.alive && rig.box.sessionsDone() == 0);
  }
  Link l(rig, primary);
  CHECK(l.ask("MCO", "phones") == 200 && rig.box.sessionsDone() == 1);
  CHECK(l.ask("GET", "/json/state") == 200 && rig.box.sessionsDone() == 1);
  // Each session counts once, a stranger's too: what is proven is the image.
  Link s(rig, stranger);
  CHECK(s.ask("MCO", "phones") == 403 && rig.box.sessionsDone() == 2);
  Link again(rig, primary);
  CHECK(again.ask("GET", "/json/info") == 200 && rig.box.sessionsDone() == 3);
}

}  // namespace

int main() {
  floor_written_only_after_health();
  crash_before_health_leaves_floor();
  rollback_below_floor_is_update_needed();
  review_compares_against_floor();
  damaged_floor_reads_as_none();
  healthy_twice_writes_once();
  write_failure_retries_next_boot();
  healthy_says_when_this_image_has_proven_itself();
  sessions_done_counts_answered_sessions();
  std::cout << "floor ok\n";
}
