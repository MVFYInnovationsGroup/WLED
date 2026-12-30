// SPDX-License-Identifier: EUPL-1.2
// Virtual controller for the relay's interop test of the tunnel. stdin and
// stdout carry the decrypted relay connection. argv[1] is the simulator's port.
#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include "Tunnel.h"
#include "Claim.h"

using namespace mco_power;

struct Up {
  std::string mac, token;
  int read(char* to, size_t size) { return int(::read(0, to, size)); }
  bool write(const char* from, size_t size) {
    while (size) {
      const auto n = ::write(1, from, size);
      if (n <= 0) return false;
      from += n;
      size -= size_t(n);
    }
    return true;
  }
  bool send(const std::string& method, const std::string& route, const std::string& extra) {
    const auto text = method + " /v1/device/" + mac + "/" + route + " HTTP/1.1\r\nHost: relay.example.test\r\n"
        "Authorization: Bearer " + token + "\r\nConnection: keep-alive\r\n" + extra + "\r\n";
    return write(text.data(), text.size());
  }
  bool piece(const char* data, size_t size) { return writeChunk(*this, data, size); }
  bool finish() { return writeLastChunk(*this); }
  bool fetchBody(const Tunnel& c) { return send("GET", std::string("body/") + c.id, ""); }
  bool startReply(const Tunnel& c, unsigned status) {
    return send("POST", std::string("reply/") + c.id, "X-MCO-Status: " + std::to_string(status) +
        "\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n");
  }
  bool receive(Response& response) {
    char c;
    while (!response.complete()) if (read(&c, 1) != 1 || !response.feed(&c, 1)) return false;
    return true;
  }
};

struct Local {
  int port, fd = -1;
  bool open() {
    close();
    fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(uint16_t(port));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0;
  }
  void close() { if (fd >= 0) ::close(fd); fd = -1; }
  int read(char* to, size_t size) { return int(recv(fd, to, size, 0)); }
  bool write(const char* from, size_t size) { return ::send(fd, from, size, MSG_NOSIGNAL) == ssize_t(size); }
};

// A new box: "claim" MAC TOKEN LABEL PHONE_HASH. Exits with the result.
static int claim(char** argv) {
  Up up{argv[2], argv[3]};
  Claim c;
  char line[640];
  if (!c.set(argv[4], argv[5])) return 20;
  const int n = c.request(line, sizeof(line), argv[2], "relay.example.test", 443, argv[3]);
  if (!n || !up.write(line, size_t(n))) return 21;
  Head head;
  while (!head.complete()) {
    const int got = up.read(head.space(), head.room());
    if (got <= 0 || !head.advance(size_t(got))) return 22;
  }
  return 100 + int(claimResult(head.status));
}

int main(int argc, char** argv) {
  if (argc == 6 && !strcmp(argv[1], "claim")) return claim(argv);
  Up up{argv[2], argv[3]};
  Local local{std::atoi(argv[1])};
  TunnelGate gate;
  auto buffers = std::make_unique<TunnelBuffers>();
  while (up.send("GET", "poll", "X-MCO-Tunnel: 1\r\n")) {
    Response response;
    if (!up.receive(response)) return 0; // relay stopped
    if (!strcmp(response.body(), "WAIT")) continue;
    Tunnel c;
    if (!parseTunnel(response.body(), response.size(), c)) return 2;
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (!gate.accept(c, uint64_t(now)) || !serveTunnel(c, up, local, *buffers)) return 3;
    Response ack;
    if (!up.receive(ack) || strcmp(ack.body(), "OK")) return 4;
  }
}
