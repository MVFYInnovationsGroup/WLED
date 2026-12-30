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

template <class Clock, class Local, class Crypto, class Store, class Policy, class Flash>
class SecureServer {
  using Socket = BoxSocket<Clock>;
  using Box = SecureBox<BoxWire, Local, Crypto, Store, Policy, Flash>;
  static constexpr unsigned slots = 4;
  // The handshake must start soon. An idle phone may keep its connection.
  static constexpr uint32_t startMillis = 4000, idleMillis = 90000, serveMillis = 12000;
  struct Slot {
    Socket socket;
    SecureSession<BoxWire, Crypto> session;
    uint32_t used = 0;
    void close() { session.close(); socket.close(); }
  };
  Slot slots_[slots];
  Box& box_;
  Local& local_;
  SecureBuffers& buffers_;
  int listener_ = -1;

  void accept_() {
    const int fd = ::accept(listener_, nullptr, nullptr);
    if (fd < 0) return;
    if (fd >= int(FD_SETSIZE) || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) < 0) { ::close(fd); return; }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    // Strangers push out strangers first, then the phone idle for longest.
    const uint32_t now = Clock::uptime();
    Slot* pick = nullptr;
    for (Slot& s : slots_) {
      if (s.socket.fd() < 0) { pick = &s; break; }
      if (!pick || (pick->session.opened() && !s.session.opened()) ||
          (pick->session.opened() == s.session.opened() && now - s.used > now - pick->used)) pick = &s;
    }
    pick->close();
    pick->socket.use(fd);
    pick->used = now;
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
      if (now - s.used >= (s.session.opened() ? idleMillis : startMillis)) { s.close(); continue; }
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
      const bool ok = s.session.opened() ? box_.serve(s.session, s.socket, local_, buffers_, moment)
                                         : box_.greet(s.session, s.socket, secret, pub, mac, moment);
      s.used = Clock::uptime();
      if (!ok) s.close();
    }
    if (FD_ISSET(listener_, &set)) accept_();
  }
};

}  // namespace mco_power
