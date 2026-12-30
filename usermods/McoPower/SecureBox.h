// SPDX-License-Identifier: EUPL-1.2
#pragma once
// What the box answers on its encrypted port (ADR 0026). Portable, so the
// host tests and the phone's own client run against this exact code.
//
// One connection is one session: a handshake, then requests in order.
//   phone: [kind 1|2] [size u16] [Noise message 1]      2 = holds an invitation
//   box:   [0x81]     [size u16] [Noise message 2]      payload: Access
//   both:  [size u16] [sealed record]                   record: [1 more|2 last] [data]
// A request is one record "METHOD path length[ content-type]", then its body.
// A reply is one record "status", then its body. Numbers are big-endian. The
// last flag is sealed, so a cut connection never looks like a short answer.
#include <stdio.h>
#include "Claim.h"
#include "Roster.h"
#include "SignedUpdate.h"
#include "Tunnel.h"

namespace mco_power {

enum class Access : uint8_t { Unknown = 0, Member = 1, Owner = 2, Invited = 3 };

constexpr size_t recordData = 1024, recordMax = 1 + recordData + noiseTag;

// The home port and the relay carry the same sessions.
struct BoxWire {
  virtual int read(char* to, size_t size) = 0;       // 0 closed, < 0 failed
  virtual bool write(const char* from, size_t size) = 0;
  virtual void allow(uint32_t millis) = 0;           // for everything until the next call
protected:
  ~BoxWire() = default;
};

// What a phone shows the relay to be let through to this box. The box makes
// it, so it can tell the relay which ones count. It opens nothing here.
template <class Crypto>
bool relayPass(char (&out)[44], const uint8_t* secret, const uint8_t* phone) {
  static const char purpose[] = "mco relay pass 1";
  const Part text[] = {{reinterpret_cast<const uint8_t*>(purpose), sizeof(purpose) - 1}, {phone, 32}};
  uint8_t bytes[32];
  if (!Crypto::hmac(bytes, secret, text, 2)) return false;
  tokenText(bytes, out);
  wipe(bytes, 32);
  return true;
}

// Control away from home, as the box knows it.
struct Cloud {
  const char* host;
  unsigned port;
  bool on;
  unsigned state; // ClaimState
};

template <class Socket, class Crypto>
class SecureSession {
  Cipher<Crypto> receive_, send_;
  uint8_t phone_[32] = {};
  bool invited_ = false, open_ = false, answered_ = false;
  uint32_t serial_ = 0;

  static bool whole(Socket& s, uint8_t* to, size_t size) {
    while (size) {
      const int n = s.read(reinterpret_cast<char*>(to), size);
      if (n <= 0) return false;
      to += n;
      size -= size_t(n);
    }
    return true;
  }
public:
  ~SecureSession() { close(); }
  void close() {
    receive_.clear();
    send_.clear();
    wipe(phone_, 32);
    open_ = invited_ = answered_ = false;
  }
  bool opened() const { return open_; }
  const uint8_t* phone() const { return phone_; }
  bool invited() const { return invited_; }
  uint32_t invitation() const { return serial_; }
  void accepted() { invited_ = false; }
  // The box has answered a request in this session (SecureBox::serve).
  bool answered() const { return answered_; }
  void markAnswered() { answered_ = true; }

  // Silent on any failure: a stranger learns nothing about the box.
  template <class Lookup>
  bool greet(Socket& s, const uint8_t* secret, const uint8_t* pub, const uint8_t* invitation, uint32_t serial,
             const uint8_t* prologue, size_t prologueSize, Lookup access) {
    close();
    using R = Responder<Crypto>;
    uint8_t in[R::helloOverhead], none[1];
    uint8_t head[3];
    if (!whole(s, head, 3) || head[0] < 1 || head[0] > 2 || (size_t(head[1]) << 8 | head[2]) != sizeof(in) ||
        !whole(s, in, sizeof(in))) return false;
    const bool invited = head[0] == 2;
    if (invited && !invitation) return false;
    R r;
    if (!r.hear(secret, pub, invited, prologue, prologueSize, in, sizeof(in), none)) return false;
    memcpy(phone_, r.phone(), 32);
    const uint8_t status = uint8_t(invited ? Access::Invited : access(phone_));
    uint8_t out[3 + 1 + R::replyOverhead] = {0x81, 0, 1 + R::replyOverhead};
    if (!r.answer(invited ? invitation : nullptr, &status, 1, out + 3, receive_, send_) ||
        !s.write(reinterpret_cast<const char*>(out), sizeof(out))) return close(), false;
    invited_ = invited;
    serial_ = serial;
    return open_ = true;
  }

  // `buffer` holds recordMax bytes. The data is left at buffer + 1.
  bool take(Socket& s, uint8_t* buffer, size_t& size, bool& last) {
    uint8_t head[2];
    if (!open_ || !whole(s, head, 2)) return false;
    const size_t sealed = size_t(head[0]) << 8 | head[1];
    if (sealed < 1 + noiseTag || sealed > recordMax || !whole(s, buffer, sealed) ||
        !receive_.open(head, 2, buffer, sealed, buffer) || buffer[0] < 1 || buffer[0] > 2) return close(), false;
    size = sealed - 1 - noiseTag;
    last = buffer[0] == 2;
    return true;
  }
  bool give(Socket& s, uint8_t* buffer, const char* data, size_t size, bool last) {
    do {
      const size_t n = size < recordData ? size : recordData, sealed = 1 + n + noiseTag;
      const uint8_t head[2] = {uint8_t(sealed >> 8), uint8_t(sealed)};
      memmove(buffer + 1, data, n);
      buffer[0] = last && n == size ? 2 : 1;
      if (!open_ || !send_.seal(head, 2, buffer, 1 + n, buffer) ||
          !s.write(reinterpret_cast<const char*>(head), 2) ||
          !s.write(reinterpret_cast<const char*>(buffer), sealed)) return close(), false;
      data += n;
      size -= n;
    } while (size);
    return true;
  }
};

struct SecureBuffers {
  TunnelBuffers tunnel;
  uint8_t in[recordMax], out[recordMax];
  char type[96];
};

struct Moment {
  uint32_t seconds; // Unix time, 0 when unknown
  uint32_t uptime;  // milliseconds
  bool away;        // reached through the relay
};

// `Policy` keeps the owner's settings: bool apps() const, bool apps(bool),
// Cloud cloud() const, const uint8_t* pass() const, null when unusable, and
// bool cloud(bool on, const char* label): the label's signature, or null to
// use the one it has.
// `Flash` is SignedUpdate's. `Socket` also has allow(milliseconds).
template <class Socket, class Local, class Crypto, class Store, class Policy, class Flash>
class SecureBox {
  using Session = SecureSession<Socket, Crypto>;
  Roster<Store>& roster_;
  Policy& policy_;
  SignedUpdate<Crypto, Flash> update_;
  Invitation invite_;
  const bool updateNeeded_;
  unsigned sessionsDone_ = 0;

  static bool pathValid(const char* path) {
    // WLED decodes %xx before matching, so an escape could hide a path.
    size_t n = 0;
    bool query = false;
    for (const char* p = path; *p; ++p, ++n) {
      if (*p <= ' ' || *p > '~') return false;
      if (*p == '?') query = true;
      if (!query && (*p == '%' || *p == '\\')) return false;
    }
    // 54ad04bd wled_server.cpp:511,518,573. Firmware has its own command.
    return path[0] == '/' && n < sizeof(Tunnel::path) && strncasecmp(path, "/update", 7);
  }

  // The part of TunnelRun's upstream that lives inside a session.
  struct Up {
    Session& session;
    Socket& socket;
    SecureBuffers& b;
    size_t length;             // of the request body
    size_t taken = 0, held = 0, at = 0;
    char head[64];
    size_t headSize = 0, headAt = 0;
    bool broken = false, ended;

    Up(Session& from, Socket& wire, SecureBuffers& work, size_t body)
        : session(from), socket(wire), b(work), length(body), ended(!body) {}

    int read(char* to, size_t size) {
      if (headAt < headSize) {
        const size_t n = size < headSize - headAt ? size : headSize - headAt;
        memcpy(to, head + headAt, n);
        headAt += n;
        return int(n);
      }
      while (at == held) {
        if (ended) return 0;
        at = 0;
        if (!session.take(socket, b.in, held, ended) || (!held && !ended) || held > length - taken ||
            (taken += held, ended != (taken == length))) return broken = true, -1;
      }
      const size_t n = size < held - at ? size : held - at;
      memcpy(to, b.in + 1 + at, n);
      at += n;
      return int(n);
    }
    bool drain() {
      char spare[128];
      while (!ended || at < held) if (read(spare, sizeof(spare)) < 0) return false;
      return !broken;
    }
    bool fetchBody(const Tunnel&) {
      headSize = size_t(snprintf(head, sizeof(head), "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n", unsigned(length)));
      return true;
    }
    bool startReply(const Tunnel&, unsigned status) { return start(status); }
    bool start(unsigned status) {
      char text[8];
      const int n = snprintf(text, sizeof(text), "%03u", status);
      return session.give(socket, b.out, text, size_t(n), false);
    }
    bool piece(const char* data, size_t size) { return session.give(socket, b.out, data, size, false); }
    bool finish() { return session.give(socket, b.out, "", 0, true); }
    bool only(unsigned status) { return drain() && start(status) && finish(); }
  };

  static unsigned statusOf(Change c) {
    switch (c) {
      case Change::Done: return 200;
      case Change::Denied: return 403;
      case Change::Unknown: return 404;
      case Change::LastOwner: return 409;
      case Change::Busy: return 409;     // from arm: "Another phone is setting up this box."
      case Change::Later: return 429;    // from arm: once per phone per 30 s, and armBudget writes per start
      case Change::Invalid: return 400;
      case Change::Full: return 507;
      case Change::UpdateNeeded: return 426; // "This box needs an update."
      default: return 500;
    }
  }
  static unsigned statusOf(Release r) {
    switch (r) {
      case Release::Good: return 200;
      case Release::Damaged: return 400;
      case Release::NotOurs: return 406;
      case Release::OtherBoard: return 412;
      case Release::Older: return 426;
      case Release::OtherServer: return 421;
      default: return 413;
    }
  }
  static void hex(char* to, const uint8_t* key) {
    for (int i = 0; i < 32; ++i) snprintf(to + 2 * i, 3, "%02x", key[i]);
  }

  bool listPhones(Up& up, const uint8_t* you) {
    char line[256], key[65];
    if (!up.start(200)) return false;
    hex(key, you);
    int n = snprintf(line, sizeof(line), "{\"you\":\"%s\",\"apps\":%s,\"phones\":[", key, policy_.apps() ? "true" : "false");
    if (!up.piece(line, size_t(n))) return false;
    for (unsigned i = 0; i < roster_.count(); ++i) {
      const Phone& p = roster_.at(i);
      hex(key, p.key);
      // "since" is when the phone joined; "pending" marks a recovery's new
      // owner during its handover, which the owners may still refuse. Until
      // then it is not an owner, as its access says.
      n = snprintf(line, sizeof(line), "%s{\"key\":\"%s\",\"name\":\"%.*s\",\"owner\":%s,\"added\":%u,\"since\":%u%s}",
                   i ? "," : "", key, int(p.nameSize), p.name, p.owner == 1 ? "true" : "false", unsigned(p.added),
                   unsigned(p.added), p.owner == 2 ? ",\"pending\":true" : "");
      if (n <= 0 || size_t(n) >= sizeof(line) || !up.piece(line, size_t(n))) return false;
    }
    return up.piece("]}", 2) && up.finish();
  }

  bool describeCloud(Up& up, const uint8_t* you) {
    const Cloud c = policy_.cloud();
    char line[420], pass[44] = {};
    if (!policy_.pass() || !relayPass<Crypto>(pass, policy_.pass(), you)) return up.only(500);
    const int n = snprintf(line, sizeof(line), "{\"host\":\"%s\",\"port\":%u,\"on\":%s,\"state\":%u,\"pass\":\"%s\"}",
        c.host, c.port, c.on ? "true" : "false", c.state, pass);
    const bool ok = n > 0 && size_t(n) < sizeof(line) && up.start(200) && up.piece(line, size_t(n)) && up.finish();
    wipe(line, sizeof(line));
    wipe(pass, sizeof(pass));
    return ok;
  }
  // A new owner decides about the cloud, not the last one.
  void startOver() {
    invite_.close();
    policy_.apps(false);
    policy_.cloud(false, nullptr);
  }

  // The image of a release this phone just had approved.
  bool install(Up& up, Socket& socket, const uint8_t* phone, Access access, const Moment& now) {
    if (access != Access::Owner || now.away) return up.only(403);
    if (!update_.begin(phone, up.length, now.uptime)) return false; // do not take megabytes for nothing
    socket.allow(updateMillis);
    char* data = up.b.tunnel.data;
    int n;
    bool ok = true;
    while ((n = up.read(data, sizeof(up.b.tunnel.data))) > 0)
      if (ok) ok = update_.write(reinterpret_cast<const uint8_t*>(data), size_t(n));
    // A cut connection leaves the running firmware as it was.
    if (n < 0) { update_.cancel(); return false; }
    return up.only(ok && update_.finish() ? 200 : 500);
  }

  // What an image below its security floor still does (SecurityFloor): find
  // and install an update, and show or leave the list. Firmware is not a
  // command, so it goes on as well (install).
  static bool belowFloorKeeps(const char* name) {
    return !strcmp(name, "release-check") || !strcmp(name, "phones") || !strcmp(name, "leave");
  }

  // Commands for the box itself. Nothing here reaches WLED.
  bool command(Up& up, const char* name, const uint8_t* phone, Access access, const Moment& now) {
    // Before anything else, arm and claim included, so nothing is changed.
    if (updateNeeded_ && !belowFloorKeeps(name)) return up.only(statusOf(Change::UpdateNeeded));
    uint8_t body[releaseHeader];
    if (up.length > sizeof(body)) return up.only(400);
    size_t size = 0;
    while (size < up.length) {
      const int n = up.read(reinterpret_cast<char*>(body) + size, sizeof(body) - size);
      if (n <= 0) return false;
      size += size_t(n);
    }
    const bool owner = access == Access::Owner;
    Change result = Change::Denied;
    if (!strcmp(name, "arm") && !now.away) {
      // Roster::arm limits the flash writes a script can make.
      result = roster_.arm(phone, now.uptime);
    } else if (!strcmp(name, "claim") && !now.away) {
      result = roster_.claim(phone, reinterpret_cast<char*>(body), size, now.seconds, now.uptime);
      // A recovery starts over when its handover ends (tick).
      if (result == Change::Done && !roster_.handingOver()) startOver();
    } else if (access == Access::Unknown) {
      result = Change::Denied;
    } else if (!strcmp(name, "phones")) {
      return up.drain() && listPhones(up, phone);
    } else if (!strcmp(name, "cloud") && !size) {
      return up.drain() && describeCloud(up, phone);
    } else if (!strcmp(name, "leave")) {
      result = roster_.remove(phone, phone);
    } else if (!owner) {
      result = Change::Denied;
    } else if (!strcmp(name, "remove")) {
      result = size == 32 ? roster_.remove(phone, body) : Change::Invalid;
    } else if (!strcmp(name, "invite")) {
      if (size < 34 || body[0] > 1 || !Roster<Store>::nameValid(reinterpret_cast<char*>(body) + 33, size - 33))
        result = Change::Invalid;
      // An invitation names no phone, so whether there is a place for it is
      // decided when a phone redeems it: one already on the list always has
      // one (Roster::add), and a new one only below maxAdded.
      else result = invite_.offer(body + 1, reinterpret_cast<char*>(body) + 33, size - 33, body[0], now.uptime)
          ? Change::Done : Change::Invalid;
    } else if (!strcmp(name, "uninvite")) {
      invite_.close();
      result = Change::Done;
    } else if (!strcmp(name, "release") && !now.away) {
      result = roster_.release(phone);
      if (result == Change::Done) startOver();
    } else if (!strcmp(name, "release-check") && !now.away) {
      return up.drain() && up.only(statusOf(update_.review(body, size, phone, now.uptime, policy_.cloud().on)));
    } else if (!strcmp(name, "cloud") && !now.away) {
      char label[87] = {};
      if (size == 87) memcpy(label, body + 1, 86);
      result = body[0] > 1 || (size != 1 && (size != 87 || !Claim::labelValid(label))) ? Change::Invalid
          : policy_.cloud(body[0], size == 87 ? label : nullptr) ? Change::Done : Change::Invalid;
    } else if (!strcmp(name, "apps") && !now.away) {
      result = size != 1 || body[0] > 1 ? Change::Invalid : policy_.apps(body[0]) ? Change::Done : Change::NotSaved;
    }
    wipe(body, sizeof(body));
    return up.only(statusOf(result));
  }

  // An owner at home: any request WLED understands, except firmware.
  bool pass(Up& up, Local& local, const char* method, const char* path) {
    char line[320];
    const bool post = !strcmp(method, "POST");
    int n = post
        ? snprintf(line, sizeof(line), "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
              "Content-Type: %s\r\nContent-Length: %u\r\n\r\n", path, up.b.type, unsigned(up.length))
        : snprintf(line, sizeof(line), "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", path);
    if (n <= 0 || size_t(n) >= sizeof(line)) return up.only(400);
    if (!local.open() || !local.write(line, size_t(n))) return local.close(), up.only(failedStatus);
    bool connected = true;
    char* data = up.b.tunnel.data;
    while ((n = up.read(data, sizeof(up.b.tunnel.data))) > 0)
      if (connected && !local.write(data, size_t(n))) connected = false;
    if (n < 0) return local.close(), false;
    Head& head = up.b.tunnel.head;
    head = Head{};
    while (connected && !head.complete()) {
      const int got = local.read(head.space(), head.room());
      if (got <= 0 || !head.advance(size_t(got))) connected = false;
    }
    if (!connected) return local.close(), up.only(failedStatus);
    if (!up.start(head.status)) return local.close(), false;
    Chunks chunks;
    size_t total = 0;
    auto piece = [&](char* from, size_t size) {
      if (head.chunked && !chunks.feed(from, size, size)) return false;
      total += size;
      return total <= maxTunnelReply && (!head.sized || total <= head.length) && (!size || up.piece(from, size));
    };
    auto finished = [&] { return head.chunked ? chunks.done() : head.sized && total == head.length; };
    bool ok = true;
    // The head buffer can hold more than one read.
    for (size_t from = 0, held = head.restSize(); ok && from < held;) {
      const size_t size = held - from < sizeof(up.b.tunnel.data) ? held - from : sizeof(up.b.tunnel.data);
      memcpy(data, head.rest() + from, size);
      ok = piece(data, size);
      from += size;
    }
    while (ok && !finished()) {
      n = local.read(data, sizeof(up.b.tunnel.data));
      if (!n && !head.sized && !head.chunked) break;
      ok = n > 0 && piece(data, size_t(n));
    }
    local.close();
    return ok && up.finish();
  }

public:
  static constexpr size_t maxBody = 262144;
  static constexpr uint32_t updateMillis = 240000;
  // `rules.security` is the floor's effective(), and `updateNeeded` its
  // below() (SecurityFloor): an image below the floor answers 426 to every
  // command but release-check, phones and leave, and still installs.
  SecureBox(Roster<Store>& roster, Policy& policy, Flash& flash, const UpdateRules& rules, bool updateNeeded)
      : roster_(roster), policy_(policy), update_(flash, rules), updateNeeded_(updateNeeded) {}
  // Completed sessions since the start, for SecurityFloor::healthy.
  unsigned sessionsDone() const { return sessionsDone_; }

  // A recovery's new owner is a member until its handover ends.
  Access access(const uint8_t* phone) const {
    const Phone* p = roster_.find(phone);
    return !p ? Access::Unknown : p->owner == 1 ? Access::Owner : Access::Member;
  }
  // Call from the loop, as Roster::tick.
  void tick(uint32_t uptime) {
    if (roster_.tick(uptime)) startOver();
  }
  bool greet(Session& session, Socket& socket, const uint8_t* secret, const uint8_t* pub, const char* mac,
             const Moment& now) {
    char prologue[24];
    const int n = snprintf(prologue, sizeof(prologue), "mco/1 %s", mac);
    const uint8_t* invitation = invite_.secret(now.uptime);
    return roster_.healthy() && session.greet(socket, secret, pub, invitation, invite_.serial(),
        reinterpret_cast<const uint8_t*>(prologue), size_t(n), [&](const uint8_t* phone) { return access(phone); });
  }

  // One request. False ends the connection.
  bool serve(Session& session, Socket& socket, Local& local, SecureBuffers& b, const Moment& now) {
    if (!request(session, socket, local, b, now)) return false;
    // A handshake and a request answered: a completed session, as the
    // floor's health signal counts them. The home port and the relay both
    // come through here.
    if (!session.answered()) {
      session.markAnswered();
      if (sessionsDone_ != ~0u) ++sessionsDone_;
    }
    return true;
  }

private:
  bool request(Session& session, Socket& socket, Local& local, SecureBuffers& b, const Moment& now) {
    size_t size;
    bool last;
    if (!session.take(socket, b.in, size, last) || !size || size > 250) return false;
    char line[251];
    memcpy(line, b.in + 1, size);
    line[size] = 0;
    if (strlen(line) != size) return false;
    char* path = strchr(line, ' ');
    char* length = path ? strchr(path + 1, ' ') : nullptr;
    if (!length) return false;
    *path++ = 0;
    *length++ = 0;
    char* type = strchr(length, ' ');
    if (type) *type++ = 0;
    size_t bytes;
    const bool firmware = !strcmp(line, "MCO") && !strcmp(path, "update");
    if (!decimal(length, 0, int(firmware ? maxFirmware : maxBody), bytes) || last != !bytes) return false;
    snprintf(b.type, sizeof(b.type), "%s", type ? type : "application/json");
    for (const char* p = b.type; *p; ++p) if (*p < ' ' || *p > '~') return false;
    Up up(session, socket, b, bytes);

    // Reaching here with an invitation proves the phone holds its secret.
    // Joining needs the home network, as every home-only command does.
    if (session.invited() && now.away) return up.only(403);
    if (session.invited()) {
      if (!invite_.secret(now.uptime) || session.invitation() != invite_.serial()) return false;
      const Change joined = roster_.add(session.phone(), invite_.name(), invite_.nameSize(), invite_.owner(), now.seconds);
      if (joined != Change::Done) return up.only(statusOf(joined)) && false;
      invite_.close();
      session.accepted();
    }
    // Looked up for every request, so a removed phone stops at once.
    const Access level = access(session.phone());
    if (firmware) return install(up, socket, session.phone(), level, now);
    if (!strcmp(line, "MCO")) return command(up, path, session.phone(), level, now);
    if (level == Access::Unknown) return up.only(403);
    const bool write = !strcmp(line, "POST");
    if ((!write && strcmp(line, "GET")) || (!write && bytes) || !pathValid(path)) return up.only(refusedStatus);
    if (level == Access::Owner && !now.away) return pass(up, local, line, path);
    Tunnel request{};
    request.write = write;
    request.length = bytes;
    strcpy(request.path, path);
    if (!tunnelPath(path, write) || (write && (bytes < 2 || bytes > maxTunnelBody)) ||
        (level != Access::Owner && request.config())) return up.only(refusedStatus);
    return serveTunnel(request, up, local, b.tunnel) && !up.broken && up.ended && up.at == up.held;
  }
};

}  // namespace mco_power
