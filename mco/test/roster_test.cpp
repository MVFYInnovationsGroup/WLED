// SPDX-License-Identifier: EUPL-1.2
// Who may control the box, and how a phone gets on or off the list.
#include <cstdlib>
#include <iostream>
#include <string>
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

int main() {
  const Key primary(1), wife(2), guest(3), thief(4);
  Flash flash;
  {
    // Being on the Wi-Fi is not enough, even for a new box.
    List box(flash);
    CHECK(box.begin(true) && box.count() == 0);
    CHECK(box.claim(thief, "Thief", 5, 0) == Change::Denied);
    CHECK(box.add(thief, "Thief", 5, true, 0) == Change::Denied);
    CHECK(box.arm(primary, 1000) == Change::Done);
    CHECK(box.claim(primary, "Owner", 5, 0) == Change::Denied);
  }
  {
    // A crash or a restart command is not a power switch, and uses it up.
    List box(flash);
    CHECK(box.begin(false) && !box.mayClaim(primary));
  }
  {
    List box(flash);
    CHECK(box.begin(true) && !box.mayClaim(primary));
    CHECK(box.arm(primary, 1000) == Change::Done);
  }
  {
    List box(flash);
    CHECK(box.begin(true) && box.mayClaim(primary) && !box.mayClaim(thief));
    box.tick(119999);
    CHECK(box.claim(thief, "Thief", 5, 0) == Change::Denied);
    CHECK(box.claim(primary, "", 0, 0) == Change::Invalid);
    CHECK(box.claim(primary, "Owner", 5, 77) == Change::Done);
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
    for (int i = 10; i < 21; ++i) CHECK(box.add(Key(i), "P", 1, false, 0) == Change::Done);
    CHECK(box.count() == maxPhones && box.add(guest, "Guest", 5, false, 0) == Change::Full);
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
    CHECK(box.begin(true) && !box.mayClaim(thief) && box.count() == maxPhones && box.find(primary)->owner);
    // Recovery replaces everyone, within two minutes.
    CHECK(box.arm(wife, 5) == Change::Done);
  }
  {
    List box(flash);
    CHECK(box.begin(true) && box.mayClaim(wife) && box.find(primary));
    CHECK(box.claim(wife, "Wife", 4, 0) == Change::Done && box.count() == 1 && !box.find(primary));
    CHECK(box.arm(primary, 5) == Change::Done);
  }
  {
    List box(flash);
    CHECK(box.begin(true) && box.mayClaim(primary));
    box.tick(120000);
    CHECK(!box.mayClaim(primary) && box.claim(primary, "Owner", 5, 0) == Change::Denied && box.find(wife));
  }
  // Damaged or unreadable storage locks the box. It never looks new.
  for (size_t at : {size_t(0), size_t(4), size_t(8), size_t(60), sizeof(RosterRecord) - 1}) {
    Flash bad = flash;
    reinterpret_cast<uint8_t*>(&bad.kept)[at] ^= 1;
    List box(bad);
    CHECK(!box.begin(true) && !box.healthy() && !box.find(wife));
    CHECK(box.arm(primary, 0) == Change::Denied && box.add(primary, "Owner", 5, true, 0) == Change::Denied);
  }
  flash.broken = true;
  { List box(flash); CHECK(!box.begin(true) && !box.find(wife)); }
  flash.broken = false;
  { List box(flash); CHECK(box.begin(false) && box.release(wife) == Change::Done && box.count() == 0); }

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
