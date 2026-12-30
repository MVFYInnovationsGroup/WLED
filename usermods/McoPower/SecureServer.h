// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The encrypted port itself, on plain sockets, so the device and the host
// probe run the same loop. One worker serves every phone in turn.
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#ifdef ESP_PLATFORM
#include <lwip/sockets.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <unistd.h>
#endif
#include "SecureBox.h"

namespace mco_power {

constexpr uint16_t securePort = 5380;

// Who holds one of the port's connections. A connection is a stranger until
// its handshake names a phone on the list.
enum class Peer : uint8_t { Roster, Other };
struct SlotView {
  bool used;
  Peer peer;
  uint32_t idle;  // milliseconds since it last did something
};
constexpr unsigned secureSlots = 4, maxOtherSlots = 2;
// A stranger's session idles out sooner than a phone's on the list.
constexpr uint32_t otherIdleMillis = 15000;

// The slot for a new connection, which is always a stranger's, or -1 to close
// it at once. A phone on the list is never pushed out, and strangers never
// hold more than maxOtherSlots: past that a stranger pushes out the stranger
// idle longest.
inline int pickSlot(const SlotView (&slots)[secureSlots]) {
  unsigned others = 0;
  int free = -1, oldest = -1;
  for (int i = 0; i < int(secureSlots); ++i) {
    const SlotView& s = slots[i];
    if (!s.used) {
      if (free < 0) free = i;
    } else if (s.peer == Peer::Other) {
      ++others;
      if (oldest < 0 || s.idle > slots[oldest].idle) oldest = i;
    }
  }
  return free >= 0 && others < maxOtherSlots ? free : oldest;
}

// One connection's addresses and WLED's setup AP, all IPv4 in network order.
struct ApView {
  bool known;  // both of the connection's addresses could be read
  uint32_t local, peer, ap, mask;  // ap is 0 while the AP is down
};
// Whether a connection may have come over the setup AP. The network stack
// takes a packet for any of the box's addresses on any of its networks, so a
// phone on the AP can dial the box's home address too: the phone's own
// address says which network it is on. What is not known counts as the AP.
inline bool viaSetupAp(const ApView& v) {
  if (!v.known) return true;
  if (!v.ap) return false;
  return v.local == v.ap || (v.peer & v.mask) == (v.ap & v.mask);
}
// The same question for a web request to WLED's server (BoxGuard): there an
// unowned box admits more on the AP (rules::refused), so failing closed is
// the other way round, and what is not known is not the AP.
inline bool webViaSetupAp(const ApView& v) { return v.known && viaSetupAp(v); }

// `Clock` supplies static uint32_t uptime(), in milliseconds, and
// static bool stopping(), checked while waiting. Clock::Guard keeps the relay's
// worker out of the box while it exists.
template <class Clock>
class BoxSocket final : public BoxWire {
  int fd_ = -1;
  uint32_t since_ = 0, allowed_ = 0;

  bool wait(bool reading) {
    for (;;) {
      const uint32_t used = uint32_t(Clock::uptime() - since_);
      if (fd_ < 0 || used >= allowed_ || Clock::stopping()) return false;
      const uint32_t step = allowed_ - used < 100 ? allowed_ - used : 100;
      fd_set set;
      FD_ZERO(&set);
      FD_SET(fd_, &set);
      timeval time{};
      time.tv_usec = decltype(time.tv_usec)(step * 1000); // int on a Mac, long elsewhere
      const int n = select(fd_ + 1, reading ? &set : nullptr, reading ? nullptr : &set, nullptr, &time);
      if (n) return n > 0;
    }
  }
public:
  int fd() const { return fd_; }
  void use(int fd) { close(); fd_ = fd; }
  void close() { if (fd_ >= 0) ::close(fd_); fd_ = -1; }
  // Everything until the next call must fit in this time.
  void allow(uint32_t millis) override { since_ = Clock::uptime(); allowed_ = millis; }
  int read(char* to, size_t size) override {
    while (wait(true)) {
      const int n = int(::recv(fd_, to, size, 0));
      if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) return n;
    }
    return -1;
  }
  bool write(const char* from, size_t size) override {
#ifdef MSG_NOSIGNAL
    constexpr int flags = MSG_NOSIGNAL;
#else
    constexpr int flags = 0;
#endif
    while (size) {
      if (!wait(false)) return false;
      const int n = int(::send(fd_, from, size, flags));
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
      if (n <= 0) return false;
      from += n;
      size -= size_t(n);
    }
    return true;
  }
};

// `LocalAddress` supplies static bool isSetupAp(int fd): whether a connection
// came in on WLED's own setup network.
template <class Clock, class LocalAddress, class Local, class Crypto, class Store, class Policy, class Flash>
class SecureServer {
  using Socket = BoxSocket<Clock>;
  using Box = SecureBox<BoxWire, Local, Crypto, Store, Policy, Flash>;
  static constexpr unsigned slots = secureSlots;
  // The handshake must start soon. An idle phone may keep its connection.
  static constexpr uint32_t startMillis = 4000, idleMillis = 90000, serveMillis = 12000;
  struct Slot {
    Socket socket;
    SecureSession<BoxWire, Crypto> session;
    uint32_t used = 0;
    // Who holds it, as of the port's last turn with the box: waiting and
    // taking a connection read this and leave the box alone.
    Peer peer = Peer::Other;
    void close() { session.close(); socket.close(); peer = Peer::Other; }
  };
  Slot slots_[slots];
  Box& box_;
  Local& local_;
  SecureBuffers& buffers_;
  int listener_ = -1;

  // Read under Clock::Guard: the list is the relay worker's too.
  Peer peerOf(const Slot& s) const {
    return s.session.opened() && !s.session.invited() && box_.access(s.session.phone()) != Access::Unknown
        ? Peer::Roster : Peer::Other;
  }
  void accept_() {
    const int fd = ::accept(listener_, nullptr, nullptr);
    if (fd < 0) return;
    // WLED opens its setup AP when it starts without Wi-Fi (const.h:291,
    // wled.h:352), with a password printed in its source (const.h:48).
    // Nobody on it reaches the box.
    if (fd >= int(FD_SETSIZE) || LocalAddress::isSetupAp(fd) ||
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) < 0) { ::close(fd); return; }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    const uint32_t now = Clock::uptime();
    SlotView view[slots];
    for (unsigned i = 0; i < slots; ++i) view[i] = {slots_[i].socket.fd() >= 0, slots_[i].peer, uint32_t(now - slots_[i].used)};
    const int at = pickSlot(view);
    if (at < 0) { ::close(fd); return; }
    Slot& pick = slots_[at];
    pick.close();
    pick.socket.use(fd);
    pick.used = now;
  }
public:
  SecureServer(Box& box, Local& local, SecureBuffers& buffers) : box_(box), local_(local), buffers_(buffers) {}
  ~SecureServer() { stop(); }
  void stop() {
    for (Slot& s : slots_) s.close();
    if (listener_ >= 0) ::close(listener_);
    listener_ = -1;
  }
  bool listening() const { return listener_ >= 0; }
  // The port it listens on, 0 when it does not.
  uint16_t port() const {
    sockaddr_in at{};
    socklen_t size = sizeof(at);
    return listener_ >= 0 && getsockname(listener_, reinterpret_cast<sockaddr*>(&at), &size) == 0 ? ntohs(at.sin_port) : 0;
  }
  bool begin(uint16_t port) {
    stop();
    listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_port = htons(port);
    at.sin_addr.s_addr = htonl(INADDR_ANY);
    if (listener_ < 0 || setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
        bind(listener_, reinterpret_cast<sockaddr*>(&at), sizeof(at)) < 0 || listen(listener_, 2) < 0) return stop(), false;
    return true;
  }
  // Waits up to 200 ms for something to do, then does one thing per phone.
  void step(const uint8_t* secret, const uint8_t* pub, const char* mac, uint32_t seconds) {
    fd_set set;
    FD_ZERO(&set);
    FD_SET(listener_, &set);
    int top = listener_;
    const uint32_t now = Clock::uptime();
    for (Slot& s : slots_) {
      if (s.socket.fd() < 0) continue;
      const uint32_t idle = !s.session.opened() ? startMillis : s.peer == Peer::Roster ? idleMillis : otherIdleMillis;
      if (now - s.used >= idle) { s.close(); continue; }
      FD_SET(s.socket.fd(), &set);
      if (s.socket.fd() > top) top = s.socket.fd();
    }
    timeval time{0, 200000};
    if (select(top + 1, &set, nullptr, nullptr, &time) <= 0) return;
    for (Slot& s : slots_) {
      if (s.socket.fd() < 0 || !FD_ISSET(s.socket.fd(), &set)) continue;
      typename Clock::Guard guard;
      const Moment moment{seconds, Clock::uptime(), false};
      s.socket.allow(s.session.opened() ? serveMillis : startMillis);
      const bool greeting = !s.session.opened();
      const bool ok = greeting ? box_.greet(s.session, s.socket, secret, pub, mac, moment)
                               : box_.serve(s.session, s.socket, local_, buffers_, moment);
      s.used = Clock::uptime();
      if (!ok) s.close();
      // A phone back on a new connection, as after a network change, takes
      // over from its old one, which would otherwise hold a place for 90 s.
      if (ok && greeting)
        for (Slot& o : slots_)
          if (&o != &s && o.session.opened() && sameBytes(o.session.phone(), s.session.phone(), 32)) o.close();
      // The turn may have changed the list, so every place is read again.
      for (Slot& o : slots_) o.peer = o.socket.fd() >= 0 ? peerOf(o) : Peer::Other;
    }
    if (FD_ISSET(listener_, &set)) accept_();
  }
};

}  // namespace mco_power
