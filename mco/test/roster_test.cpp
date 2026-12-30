// SPDX-License-Identifier: EUPL-1.2
// Who may control the box, and how a phone gets on or off the list.
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include "PowerCount.h"
#include "Roster.h"

using namespace mco_power;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

struct Flash {
  RosterRecord kept{};
  bool written = false, full = false, broken = false;
  int saves = 0;
  Load load(RosterRecord& out) {
    if (broken) return Load::Failed;
    if (!written) return Load::Empty;
    out = kept;
    return Load::Found;
  }
  bool save(const RosterRecord& r) {
    if (full) return false;
    kept = r;
    written = true;
    ++saves;
    return true;
  }
};
using List = Roster<Flash>;
struct Key {
  uint8_t b[32] = {};
  explicit Key(int n) { b[0] = uint8_t(n); b[31] = 9; }
  operator const uint8_t*() const { return b; }
};
static bool name(const std::string& s) { return List::nameValid(s.data(), s.size()); }

// The power-on count's own storage, for the boots below.
struct PowerFlash {
  PowerRecord kept{};
  bool written = false;
  Load load(PowerRecord& out) { if (!written) return Load::Empty; out = kept; return Load::Found; }
  bool save(const PowerRecord& r) { kept = r; written = true; return true; }
};
// One start of a box as the device makes it: the power-on count first, then
// the list with that count. `lasts` runs it past the short window.
struct Board {
  Flash flash;
  PowerFlash power;
  PowerCount<PowerFlash> count{power};
  bool start(List& box, bool powerOn, bool lasts) {
    count.boot(powerOn);
    const bool ok = box.begin(powerOn, count.count());
    if (box.recovering()) count.clear();
    if (lasts) count.lasted();
    return ok;
  }
  // The power stays on until `uptime`, as secureRun's loop sees it.
  bool stays(List& box, uint32_t uptime) {
    if (uptime >= PowerCount<PowerFlash>::shortMillis) count.lasted();
    return box.tick(uptime);
  }
};

static uint32_t fnv(const RosterRecord& r) {
  uint32_t h = 2166136261u;
  const uint8_t* p = reinterpret_cast<const uint8_t*>(&r);
  for (size_t i = 0; i < offsetof(RosterRecord, sum); ++i) h = (h ^ p[i]) * 16777619u;
  return h;
}
static Phone phone(const Key& key, const char* name, uint8_t owner, uint32_t added) {
  Phone p{};
  memcpy(p.key, key.b, 32);
  p.nameSize = uint8_t(strlen(name));
  memcpy(p.name, name, p.nameSize);
  p.owner = owner;
  p.added = added;
  return p;
}

const Key owner(1), wife(2), newcomer(5), installer(6), stranger(7);

// A box that `owner` claimed, with wife on it too.
static void own(Flash& flash) {
  List box(flash);
  CHECK(box.begin(true, 0) && box.arm(owner, 1000) == Change::Done);
  CHECK(box.begin(true, 0) && box.claim(owner, "Owner", 5, 10, 1000) == Change::Done);
  CHECK(box.add(wife, "Wife", 4, false, 11) == Change::Done);
}
// Recovery by newcomer: an arm, three proven short power-ons, then the claim
// at `uptime` in the start after them.
static void recover(Flash& flash, List& box, uint32_t uptime) {
  own(flash);
  CHECK(box.begin(true, 0) && box.arm(newcomer, 1000) == Change::Done);
  CHECK(box.begin(true, powerOnsToRecover) && box.recovering() && box.mayClaim(newcomer));
  CHECK(box.claim(newcomer, "New", 3, 99, uptime) == Change::Done);
}

static void arm_of_second_key_is_busy() {
  Flash flash;
  List box(flash);
  CHECK(box.begin(true, 0));
  // A stranger on the Wi-Fi arms first. The installer hears so.
  CHECK(box.arm(stranger, 1000) == Change::Done);
  const int saves = flash.saves;
  CHECK(box.arm(installer, 2000) == Change::Busy);
  // The claimant is unchanged, but its arm opens nothing any more: nobody
  // takes a box by another phone's power cycle. That is one write, however
  // many phones ask.
  CHECK(sameBytes(flash.kept.armed, stranger, 32) && flash.kept.isArmed && flash.saves == saves + 1);
  CHECK(box.arm(Key(8), 3000) == Change::Busy && box.arm(stranger, 40000) == Change::Busy && flash.saves == saves + 1);
  CHECK(box.begin(true, 0) && !box.mayClaim(stranger) && !box.mayClaim(installer) && !flash.kept.isArmed);
  CHECK(box.claim(stranger, "Thief", 5, 0, 1000) == Change::Denied && box.count() == 0);
  // The installer arms first: the stranger hears Busy, and cannot claim.
  CHECK(box.arm(installer, 1000) == Change::Done && box.arm(stranger, 2000) == Change::Busy);
  CHECK(box.begin(true, 0) && !box.mayClaim(stranger) && !box.mayClaim(installer));
  // Alone, the installer's arm and one power cycle are enough, as before.
  CHECK(box.arm(installer, 1000) == Change::Done);
  CHECK(box.begin(true, 0) && box.mayClaim(installer) && !box.mayClaim(stranger));
  CHECK(box.claim(installer, "Installer", 9, 0, 1000) == Change::Done && box.find(installer)->owner == 1);
}

static void same_key_rearm_writes_nothing() {
  Flash flash;
  List box(flash);
  CHECK(box.begin(true, 0) && box.arm(installer, 1000) == Change::Done);
  const int saves = flash.saves;
  // One arm per phone per 30 s.
  CHECK(box.arm(installer, 30999) == Change::Later && flash.saves == saves);
  CHECK(box.arm(installer, 31000) == Change::Done && flash.saves == saves);
  CHECK(box.arm(installer, 61000) == Change::Done && flash.saves == saves);
  // Still the first arm: it expires five minutes after it was made.
  box.tick(300999);
  CHECK(flash.kept.isArmed && flash.saves == saves);
  box.tick(301000);
  CHECK(!flash.kept.isArmed && flash.saves == saves + 1);
}

static void arm_expiry_frees_the_slot() {
  Flash flash;
  List box(flash);
  CHECK(box.begin(true, 0) && box.arm(stranger, 1000) == Change::Done);
  box.tick(300999);
  CHECK(box.arm(installer, 300999) == Change::Busy);
  // That made the stranger's arm useless. It still holds the slot until it expires.
  box.tick(301000);
  CHECK(box.arm(installer, 331000) == Change::Done && sameBytes(flash.kept.armed, installer, 32));
  box.tick(631000);
  CHECK(!flash.kept.isArmed && box.arm(stranger, 631000) == Change::Done);
  CHECK(box.begin(true, 0) && box.mayClaim(stranger) && !box.mayClaim(installer));
}

static void arm_budget_exhausted_gives_429() {
  Flash flash;
  List box(flash);
  CHECK(box.begin(true, 0));
  const int start = flash.saves;
  uint32_t t = 1000;
  // Six arms and their ends: twelve writes. A busy arm's end writes nothing,
  // because it opens nothing.
  for (int i = 0; i < List::armBudget / 2; ++i) {
    CHECK(box.arm(Key(40 + i), t) == Change::Done);
    if (!i) CHECK(box.arm(installer, t) == Change::Busy);
    t += 300000;
    box.tick(t);
    CHECK(!flash.kept.isArmed || !i);
  }
  CHECK(flash.saves == start + List::armBudget);
  // The thirteenth write: no more arms from any phone until the next start.
  CHECK(box.arm(Key(60), t) == Change::Later && box.arm(Key(40), t + 60000) == Change::Later);
  CHECK(flash.saves == start + List::armBudget);
  CHECK(box.begin(true, 0) && box.arm(Key(60), t) == Change::Done);
}

static void owned_box_one_power_on_refuses_claim() {
  Flash flash;
  own(flash);
  List box(flash);
  CHECK(box.begin(true, 0) && box.arm(newcomer, 1000) == Change::Done);
  // One real power-on is what an unowned box needs, not an owned one.
  CHECK(box.begin(true, 0) && !box.recovering() && !box.mayClaim(newcomer));
  CHECK(box.claim(newcomer, "New", 3, 0, 1000) == Change::Denied && box.count() == 2 && box.find(owner)->owner == 1);
  CHECK(box.begin(true, 1) && !box.mayClaim(newcomer) && box.begin(true, 2) && !box.mayClaim(newcomer));
  CHECK(flash.kept.isArmed); // waiting through the short power-ons
  // A crash or a restart command is no power-on, and uses the arm up.
  CHECK(box.begin(false, 0) && !flash.kept.isArmed);
  CHECK(box.begin(true, powerOnsToRecover) && !box.mayClaim(newcomer));
}

static void arm_in_claim_window_is_busy() {
  // Once a claim window is open, another phone's arm is refused and cannot
  // spoil the claim.
  Flash flash;
  List box(flash);
  own(flash);
  CHECK(box.begin(true, 0) && box.arm(newcomer, 1000) == Change::Done);
  CHECK(box.begin(true, powerOnsToRecover) && box.recovering());
  CHECK(box.arm(stranger, 2000) == Change::Busy && !flash.kept.isArmed);
  CHECK(box.claim(newcomer, "New", 3, 99, 3000) == Change::Done && box.find(newcomer)->owner == 2);
  // The same on a box nobody owns.
  Flash fresh;
  List open(fresh);
  CHECK(open.begin(true, 0) && open.arm(installer, 1000) == Change::Done && open.begin(true, 0));
  CHECK(open.arm(stranger, 2000) == Change::Busy && open.claim(installer, "Installer", 9, 0, 3000) == Change::Done);
  // A window that closed takes arms again.
  CHECK(open.arm(stranger, 40000) == Change::Done);
}

static void owned_box_three_short_power_ons_accepts_claim() {
  Board board;
  own(board.flash);
  List box(board.flash);
  CHECK(board.start(box, true, true) && box.arm(newcomer, 40000) == Change::Done);
  // Unplugged before 30 s, three times. Each start knows only the ones before it.
  for (int i = 0; i < powerOnsToRecover; ++i)
    CHECK(board.start(box, true, false) && !box.mayClaim(newcomer) && box.find(owner));
  CHECK(board.start(box, true, false) && box.recovering() && box.mayClaim(newcomer) && !box.mayClaim(stranger));
  // The window opens once: the count is used up.
  CHECK(board.power.kept.count == 0 && !board.power.kept.pending);
  CHECK(box.claim(newcomer, "New", 3, 99, 1000) == Change::Done && box.find(newcomer)->owner == 2);
  CHECK(box.find(owner)->owner == 1 && box.find(wife) && box.count() == 3 && !box.mayClaim(newcomer));
}

static void two_short_one_long_never_opens_recovery() {
  Board board;
  own(board.flash);
  List box(board.flash);
  CHECK(board.start(box, true, true) && box.arm(newcomer, 40000) == Change::Done);
  // A storm: two short power-ons, then the power stays.
  CHECK(board.start(box, true, false) && !box.mayClaim(newcomer));
  CHECK(board.start(box, true, false) && !box.mayClaim(newcomer));
  CHECK(board.start(box, true, true) && !box.mayClaim(newcomer));
  CHECK(board.start(box, true, false) && !box.recovering() && !box.mayClaim(newcomer));
  // It stays on: the arm expires, and the owners keep the box.
  CHECK(!box.tick(300000) && !board.flash.kept.isArmed);
  for (int i = 0; i < 4; ++i) CHECK(board.start(box, true, false) && !box.mayClaim(newcomer));
  CHECK(box.count() == 2 && box.find(owner)->owner == 1 && !box.find(newcomer));
  {
    // Two short, then two minutes: an arm kept from an earlier start ends at
    // 30 s of uptime, when the count does. Only an unbroken run of short
    // power-ons keeps it.
    Board storm;
    own(storm.flash);
    List again(storm.flash);
    CHECK(storm.start(again, true, true) && again.arm(newcomer, 40000) == Change::Done);
    CHECK(storm.start(again, true, false) && storm.start(again, true, false) && storm.start(again, true, false));
    CHECK(!storm.stays(again, 29999) && storm.flash.kept.isArmed);
    CHECK(!storm.stays(again, 120000) && !storm.flash.kept.isArmed);
    // An arm made now has its five minutes again.
    CHECK(again.arm(newcomer, 130000) == Change::Done && !again.tick(429999) && storm.flash.kept.isArmed);
    CHECK(!again.tick(430000) && !storm.flash.kept.isArmed);
    for (int i = 0; i < 4; ++i) CHECK(storm.start(again, true, false) && !again.mayClaim(newcomer));
  }
  {
    // Power-ons of 2 min, 10 s and 4 min, then three short ones.
    Board mixed;
    own(mixed.flash);
    List again(mixed.flash);
    CHECK(mixed.start(again, true, true) && again.arm(newcomer, 40000) == Change::Done);
    CHECK(mixed.start(again, true, false) && !mixed.stays(again, 120000));
    CHECK(mixed.start(again, true, false) && !mixed.stays(again, 10000));
    CHECK(mixed.start(again, true, false) && !mixed.stays(again, 240000));
    for (int i = 0; i < 4; ++i) CHECK(mixed.start(again, true, false) && !again.mayClaim(newcomer) && !again.recovering());
    CHECK(again.count() == 2 && !again.find(newcomer));
  }
}

static void handover_keeps_old_phones_30_minutes() {
  Flash flash;
  List box(flash);
  recover(flash, box, 1000);
  CHECK(box.count() == 3 && box.find(newcomer)->owner == 2 && box.find(owner)->owner == 1 && box.find(wife));
  // Not an owner yet: it cannot push anyone out or give the box away.
  CHECK(box.remove(newcomer, owner) == Change::Denied && box.remove(newcomer, wife) == Change::Denied);
  CHECK(box.release(newcomer) == Change::Denied && box.count() == 3);
  // A guest's invitation scanned again takes nothing away and gives nothing.
  CHECK(box.add(newcomer, "New", 3, false, 0) == Change::Done && box.find(newcomer)->owner == 2);
  // Nobody arms during a handover.
  CHECK(box.arm(stranger, 1000) == Change::Busy && box.arm(owner, 1000) == Change::Busy);
  CHECK(!box.tick(1000 + List::handoverMillis - 1) && box.count() == 3);
  CHECK(box.tick(1000 + List::handoverMillis) && box.count() == 1 && box.find(newcomer)->owner == 1);
  CHECK(!box.find(owner) && !box.find(wife) && !box.tick(1000 + 2 * List::handoverMillis));
}

static void old_owner_removes_pending_owner() {
  Flash flash;
  List box(flash);
  recover(flash, box, 1000);
  CHECK(box.remove(wife, newcomer) == Change::Denied); // a guest cannot
  CHECK(box.remove(owner, newcomer) == Change::Done && !box.find(newcomer) && box.count() == 2);
  // No handover is left to finish, and the box takes an arm again.
  CHECK(!box.tick(1000 + List::handoverMillis) && box.find(owner)->owner == 1 && box.find(wife));
  CHECK(box.arm(stranger, 1000 + List::handoverMillis) == Change::Done);
  // The newcomer may also give up by itself.
  Flash other;
  List again(other);
  recover(other, again, 1000);
  CHECK(again.remove(newcomer, newcomer) == Change::Done && !again.tick(1000 + List::handoverMillis) && again.count() == 2);
}

static void handover_survives_reboot_and_restarts_window() {
  Flash flash;
  List box(flash);
  recover(flash, box, 100000);
  CHECK(!box.tick(100000 + List::handoverMillis - 1));
  // A restart, whatever kind, gives the old owners the whole time again.
  CHECK(box.begin(false, 0) && box.find(newcomer)->owner == 2 && box.find(owner)->owner == 1 && box.count() == 3);
  CHECK(!box.tick(List::handoverMillis - 1) && box.count() == 3);
  CHECK(box.tick(List::handoverMillis) && box.count() == 1 && box.find(newcomer)->owner == 1);
  List after(flash);
  CHECK(after.begin(true, 0) && after.count() == 1 && after.find(newcomer)->owner == 1 && !after.tick(List::handoverMillis));
}

static void mco1_record_migrates() {
  // A list written before handovers existed.
  RosterRecord old{};
  old.magic = 0x314f434d; // MCO1
  old.count = 2;
  old.phones[0] = phone(owner, "Owner", 1, 10);
  old.phones[1] = phone(wife, "Wife", 0, 11);
  old.sum = fnv(old);
  Flash flash;
  flash.kept = old;
  flash.written = true;
  {
    List box(flash);
    CHECK(box.begin(true, 0) && box.count() == 2 && box.find(owner)->owner == 1 && box.find(wife));
    CHECK(flash.kept.magic == 0x314f434d && flash.saves == 0); // reading writes nothing
    CHECK(box.add(Key(9), "Guest", 5, false, 12) == Change::Done);
    CHECK(flash.kept.magic == 0x324f434d && flash.kept.count == 3 && flash.kept.sum == fnv(flash.kept)); // MCO2
  }
  {
    List box(flash);
    CHECK(box.begin(false, 0) && box.count() == 3 && box.find(owner)->owner == 1);
  }
  // An armed MCO1 list is used up at the start, and written as MCO2.
  {
    Flash armed;
    armed.kept = old;
    armed.kept.isArmed = 1;
    memcpy(armed.kept.armed, newcomer.b, 32);
    armed.kept.sum = fnv(armed.kept);
    armed.written = true;
    List box(armed);
    CHECK(box.begin(false, 0) && !armed.kept.isArmed && armed.kept.magic == 0x324f434d);
  }
  // A list from before the limit may hold 12. A recovery on it says so.
  {
    RosterRecord full = old;
    full.count = maxPhones;
    for (unsigned i = 2; i < maxPhones; ++i) full.phones[i] = phone(Key(int(20 + i)), "P", 0, 12);
    full.sum = fnv(full);
    Flash flash12;
    flash12.kept = full;
    flash12.written = true;
    List box(flash12);
    CHECK(box.begin(true, 0) && box.count() == maxPhones && box.arm(newcomer, 1000) == Change::Done);
    CHECK(box.begin(true, powerOnsToRecover) && box.mayClaim(newcomer));
    CHECK(box.claim(newcomer, "New", 3, 0, 1000) == Change::Full && box.count() == maxPhones && !box.find(newcomer));
    CHECK(box.add(Key(9), "Guest", 5, false, 0) == Change::Full);
  }
  // MCO1 had no handover and no busy arm. A list that claims one is damaged,
  // and so is an MCO2 list with two recovery owners, or one and an arm.
  const auto damaged = [&](RosterRecord r) {
    r.sum = fnv(r);
    Flash bad;
    bad.kept = r;
    bad.written = true;
    List box(bad);
    return !box.begin(true, 0) && !box.healthy();
  };
  RosterRecord r = old;
  r.phones[1].owner = 2;
  CHECK(damaged(r));
  r = old;
  r.isArmed = 2;
  CHECK(damaged(r));
  r = old;
  r.magic = 0x324f434d;
  r.phones[1].owner = 2;
  CHECK(!damaged(r)); // one recovery owner is a handover
  r.phones[1].owner = 3;
  CHECK(damaged(r));
  r.phones[0].owner = 2;
  r.phones[1].owner = 2;
  CHECK(damaged(r));
  r.phones[1].owner = 0;
  r.isArmed = 1;
  CHECK(damaged(r));
  r = old;
  r.magic = 0x334f434d; // MCO3, from a later image
  CHECK(damaged(r));
}

int main() {
  arm_of_second_key_is_busy();
  same_key_rearm_writes_nothing();
  arm_expiry_frees_the_slot();
  arm_budget_exhausted_gives_429();
  owned_box_one_power_on_refuses_claim();
  arm_in_claim_window_is_busy();
  owned_box_three_short_power_ons_accepts_claim();
  two_short_one_long_never_opens_recovery();
  handover_keeps_old_phones_30_minutes();
  old_owner_removes_pending_owner();
  handover_survives_reboot_and_restarts_window();
  mco1_record_migrates();
  const Key primary(1), wife(2), guest(3), thief(4);
  Flash flash;
  {
    // Being on the Wi-Fi is not enough, even for a new box.
    List box(flash);
    CHECK(box.begin(true, 0) && box.count() == 0);
    CHECK(box.claim(thief, "Thief", 5, 0, 0) == Change::Denied);
    CHECK(box.add(thief, "Thief", 5, true, 0) == Change::Denied);
    CHECK(box.arm(primary, 1000) == Change::Done);
    CHECK(box.claim(primary, "Owner", 5, 0, 0) == Change::Denied);
  }
  {
    // A crash or a restart command is not a power switch, and uses it up.
    List box(flash);
    CHECK(box.begin(false, 0) && !box.mayClaim(primary));
  }
  {
    List box(flash);
    CHECK(box.begin(true, 0) && !box.mayClaim(primary));
    CHECK(box.arm(primary, 1000) == Change::Done);
  }
  {
    List box(flash);
    CHECK(box.begin(true, 0) && box.mayClaim(primary) && !box.mayClaim(thief));
    box.tick(119999);
    CHECK(box.claim(thief, "Thief", 5, 0, 119999) == Change::Denied);
    CHECK(box.claim(primary, "", 0, 0, 119999) == Change::Invalid);
    CHECK(box.claim(primary, "Owner", 5, 77, 119999) == Change::Done);
    CHECK(!box.mayClaim(primary));
    const Phone* p = box.find(primary);
    CHECK(p && p->owner && p->added == 77 && std::string(p->name, p->nameSize) == "Owner");
    CHECK(box.add(wife, "Wife", 4, true, 78) == Change::Done);
    CHECK(box.add(guest, "Guest", 5, false, 79) == Change::Done);
    // Only owners remove others. Anyone may leave.
    CHECK(box.remove(guest, primary) == Change::Denied);
    CHECK(box.remove(thief, thief) == Change::Denied);
    CHECK(box.release(guest) == Change::Denied);
    CHECK(box.remove(primary, thief) == Change::Unknown);
    CHECK(box.remove(guest, guest) == Change::Done && !box.find(guest));
    CHECK(box.remove(primary, wife) == Change::Done && box.count() == 1);
    CHECK(box.remove(primary, primary) == Change::LastOwner && box.find(primary));
    // The same phone twice stays one phone and never loses its rights.
    CHECK(box.add(primary, "Again", 5, false, 80) == Change::Done);
    CHECK(box.count() == 1 && box.find(primary)->owner);
    for (int i = 10; i < 20; ++i) CHECK(box.add(Key(i), "P", 1, false, 0) == Change::Done);
    // Invitations stop one short of the list, so a recovery always has room.
    CHECK(box.count() == maxAdded && maxAdded == maxPhones - 1);
    CHECK(box.add(guest, "Guest", 5, false, 0) == Change::Full && box.count() == maxAdded);
    CHECK(box.add(Key(19), "P", 1, true, 0) == Change::Done && box.find(Key(19))->owner == 1); // again: no new phone
    // Storage refused: the list must not run ahead of it.
    flash.full = true;
    CHECK(box.remove(primary, Key(10)) == Change::NotSaved && box.find(Key(10)));
    CHECK(box.arm(thief, 0) == Change::NotSaved);
    flash.full = false;
    // A request nobody follows up on expires after five minutes.
    CHECK(box.arm(thief, 200000) == Change::Done);
    box.tick(499999);
    CHECK(flash.kept.isArmed);
    box.tick(500000);
    CHECK(!flash.kept.isArmed);
  }
  {
    List box(flash);
    CHECK(box.begin(true, 0) && !box.mayClaim(thief) && box.count() == maxAdded && box.find(primary)->owner);
    CHECK(box.arm(wife, 5) == Change::Done);
  }
  {
    // Recovery on an owned box: three proven short power-ons after the arm.
    // Fewer open nothing, and the arm waits through them.
    List box(flash);
    for (uint8_t proven = 0; proven < powerOnsToRecover; ++proven) {
      CHECK(box.begin(true, proven) && !box.mayClaim(wife) && box.find(primary));
      CHECK(box.claim(wife, "Wife", 4, 0, 1000) == Change::Denied);
    }
    CHECK(box.begin(true, powerOnsToRecover) && box.mayClaim(wife) && box.find(primary));
    // The new owner joins beside everyone for the handover, in the place
    // invitations leave free: nobody has to make room.
    CHECK(box.claim(wife, "Wife", 4, 0, 1000) == Change::Done && box.count() == maxPhones && box.find(primary));
    // Recovery replaces everyone once the handover is over.
    CHECK(!box.tick(1000 + List::handoverMillis - 1) && box.find(primary));
    CHECK(box.tick(1000 + List::handoverMillis) && box.count() == 1 && !box.find(primary) && box.find(wife)->owner == 1);
    CHECK(box.arm(primary, 1000 + List::handoverMillis) == Change::Done);
  }
  {
    List box(flash);
    CHECK(box.begin(true, powerOnsToRecover) && box.mayClaim(primary));
    box.tick(120000);
    CHECK(!box.mayClaim(primary) && box.claim(primary, "Owner", 5, 0, 120000) == Change::Denied && box.find(wife));
  }
  // Damaged or unreadable storage locks the box. It never looks new.
  for (size_t at : {size_t(0), size_t(4), size_t(8), size_t(60), sizeof(RosterRecord) - 1}) {
    Flash bad = flash;
    reinterpret_cast<uint8_t*>(&bad.kept)[at] ^= 1;
    List box(bad);
    CHECK(!box.begin(true, 0) && !box.healthy() && !box.find(wife));
    CHECK(box.arm(primary, 0) == Change::Denied && box.add(primary, "Owner", 5, true, 0) == Change::Denied);
  }
  flash.broken = true;
  { List box(flash); CHECK(!box.begin(true, 0) && !box.find(wife)); }
  flash.broken = false;
  { List box(flash); CHECK(box.begin(false, 0) && box.release(wife) == Change::Done && box.count() == 0); }

  CHECK(name("Owner’s iPhone") && name("Мама") && name("📱"));
  for (const char* bad : {"", "a\"b", "a\\b", "a\nb", "\x7f", "\xff", "\xc3", "\xc0\xaf", "\xed\xa0\x80", "\xc2\x80", "\xf0\x9f\x93"})
    CHECK(!name(bad));
  CHECK(name(std::string(48, 'a')) && !name(std::string(49, 'a')));

  Invitation invite;
  const Key secret(5);
  CHECK(!invite.secret(0) && !invite.offer(secret, "", 0, false, 0));
  CHECK(invite.offer(secret, "Mom", 3, false, 1000));
  CHECK(sameBytes(invite.secret(1000 + Invitation::life - 1), secret, 32) && !invite.owner());
  CHECK(!invite.secret(1000 + Invitation::life) && !invite.secret(1000));
  CHECK(invite.offer(secret, "Mom", 3, true, 0xfffffff0u) && invite.secret(5) && invite.owner());
  invite.close();
  CHECK(!invite.secret(6));
  std::cout << "roster ok\n";
}
