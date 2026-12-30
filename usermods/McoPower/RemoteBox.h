// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The encrypted port's other door (ADR 0026): the same sessions, carried by
// the relay. The relay sees sizes and times, never what is inside. It hands
// over one exchange at a time: everything one side has to say, then the
// answer. Portable, so the host tests and the relay interop run this code.
#include "Claim.h"
#include "SecureBox.h"

namespace mco_power {

// A complete away request of the app: its line and 16 KB of body, sealed.
constexpr size_t maxSealed = 17408;

struct Sealed {
  char id[33];
  char channel[33]; // chosen by the phone, one per session
  size_t length;
  uint64_t until;
};

// ID SEAL CHANNEL LENGTH UNTIL
inline bool parseSealed(const char* text, size_t size, Sealed& out) {
  if (size < 60 || size > maxCommand || memchr(text, 0, size)) return false;
  char buffer[maxCommand + 1];
  memcpy(buffer, text, size);
  buffer[size] = 0;
  char* fields[5] = {buffer};
  unsigned count = 1;
  for (char* p = buffer; *p; ++p) {
    if (*p != ' ') continue;
    if (count == 5) return false;
    *p = 0;
    fields[count++] = p + 1;
  }
  out = Sealed{};
  return count == 5 && identifier(fields[0], out.id) && !strcmp(fields[1], "SEAL") &&
      identifier(fields[2], out.channel) && decimal(fields[3], 1, int(maxSealed), out.length) &&
      epochMillis(fields[4], out.until);
}

// The fingerprints the relay may let through, as a JSON body. The relay never
// sees a pass before a phone uses it, and no pass opens anything on the box.
constexpr size_t passListSize = 16 + maxPhones * 67;
template <class Crypto, class Store>
bool passList(char* out, size_t size, const Roster<Store>& roster, const uint8_t* secret) {
  if (size < passListSize) return false;
  size_t at = size_t(snprintf(out, size, "{\"phones\":["));
  for (unsigned i = 0; i < roster.count(); ++i) {
    char pass[44];
    uint8_t hash[32];
    if (!relayPass<Crypto>(pass, secret, roster.at(i).key)) return false;
    const Part text[] = {{reinterpret_cast<const uint8_t*>(pass), 43}};
    if (!Crypto::hash(hash, text, 1)) return false;
    if (i) out[at++] = ',';
    out[at++] = '"';
    for (int k = 0; k < 32; ++k, at += 2) snprintf(out + at, 3, "%02x", hash[k]);
    out[at++] = '"';
  }
  memcpy(out + at, "]}", 3);
  return true;
}

// `Carrier` is the relay connection: read, write, fetchBody(Sealed) and
// startReply(Sealed, status), as in Tunnel.h.
template <class Carrier>
class RelayWire final : public BoxWire {
  Carrier* carrier_ = nullptr;
  const Sealed* s_ = nullptr;
  Head head_;
  char out_[1100];
  size_t held_ = 0, rest_ = 0, left_ = 0;
  bool asked_ = false, begun_ = false, broken_ = false;

  bool ask() {
    asked_ = true;
    head_ = Head{};
    if (!carrier_->fetchBody(*s_)) return false;
    while (!head_.complete()) {
      const int n = carrier_->read(head_.space(), head_.room());
      if (n <= 0 || !head_.advance(size_t(n))) return false;
    }
    return head_.status == 200 && head_.sized && head_.length == s_->length && head_.restSize() <= s_->length;
  }
  bool flush() {
    if (broken_) return false;
    if (!begun_ && !(begun_ = carrier_->startReply(*s_, 200))) return broken_ = true, false;
    if (held_ && !writeChunk(*carrier_, out_, held_)) return broken_ = true, false;
    held_ = 0;
    return true;
  }
public:
  void start(Carrier& carrier, const Sealed& s) {
    carrier_ = &carrier;
    s_ = &s;
    held_ = rest_ = 0;
    left_ = s.length;
    asked_ = begun_ = broken_ = false;
  }
  void allow(uint32_t) override {} // the relay connection keeps its own time
  int read(char* to, size_t size) override {
    if (broken_) return -1;
    if (!asked_ && !ask()) return broken_ = true, -1;
    if (!left_) return 0;
    size_t n = head_.restSize() - rest_;
    if (n) {
      n = n < size ? n : size;
      memcpy(to, head_.rest() + rest_, n);
      rest_ += n;
    } else {
      const int got = carrier_->read(to, size < left_ ? size : left_);
      if (got <= 0) return broken_ = true, -1;
      n = size_t(got);
    }
    left_ -= n;
    return int(n);
  }
  bool write(const char* from, size_t size) override {
    while (size) {
      const size_t room = sizeof(out_) - held_, n = size < room ? size : room;
      memcpy(out_ + held_, from, n);
      held_ += n;
      from += n;
      size -= n;
      if (held_ == sizeof(out_) && !flush()) return false;
    }
    return !broken_;
  }
  // One exchange carries exactly one message.
  bool consumed() const { return !broken_ && asked_ && !left_; }
  // Leaves the relay connection ready for the next command, or says it isn't.
  bool end() {
    char spare[128];
    while (left_) if (read(spare, sizeof(spare)) <= 0) return false;
    if (!begun_ && !held_) return !broken_ && carrier_->startReply(*s_, 410) && writeLastChunk(*carrier_);
    return flush() && writeLastChunk(*carrier_);
  }
};

template <class Carrier, class Crypto>
class RemoteBox {
  static constexpr unsigned slots = 3;
  static constexpr uint32_t idleMillis = 90000;
  struct Slot {
    char channel[33] = {};
    SecureSession<BoxWire, Crypto> session;
    uint32_t used = 0;
    void close() { session.close(); channel[0] = 0; }
  };
  Slot slots_[slots];
  RelayWire<Carrier> wire_;

public:
  void close() { for (Slot& s : slots_) s.close(); }

  // False when the relay connection can no longer be trusted.
  template <class Box, class Local>
  bool exchange(const Sealed& s, Carrier& carrier, Box& box, Local& local, SecureBuffers& buffers,
                const uint8_t* secret, const uint8_t* pub, const char* mac, uint32_t seconds, uint32_t uptime) {
    Slot* slot = nullptr;
    for (Slot& each : slots_) {
      if (each.channel[0] && uint32_t(uptime - each.used) >= idleMillis) each.close();
      if (each.channel[0] && !strcmp(each.channel, s.channel)) slot = &each;
    }
    const bool known = slot;
    if (!known) for (Slot& each : slots_) {
      if (!each.channel[0]) { slot = &each; break; }
      if (!slot || uint32_t(uptime - each.used) > uint32_t(uptime - slot->used)) slot = &each;
    }
    if (!known) {
      slot->close();
      memcpy(slot->channel, s.channel, sizeof(slot->channel));
    }
    slot->used = uptime;
    wire_.start(carrier, s);
    const Moment now{seconds, uptime, true};
    const bool ok = known ? box.serve(slot->session, wire_, local, buffers, now)
                          : box.greet(slot->session, wire_, secret, pub, mac, now);
    if (!ok || !wire_.consumed()) slot->close();
    return wire_.end();
  }
};

}  // namespace mco_power
