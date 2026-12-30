// SPDX-License-Identifier: EUPL-1.2
// mco-test: -lcrypto
// A virtual box for the interop test of the app's client: the real server,
// keys and phone list, in front of the simulator.
// Usage: secure_probe PORT SIMULATOR_PORT MAC FOLDER [power]
//    or: secure_probe relay SIMULATOR_PORT MAC FOLDER TOKEN HOME_PORT
// The second one is the same box reached through the relay. stdin and stdout
// then carry its decrypted connection, for the relay's interop test of
// sealed sessions.
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include "openssl_crypto.h"
#include "RemoteBox.h"
#include "SecureServer.h"

using namespace mco_power;

struct Clock {
  static uint32_t uptime() {
    static const auto start = std::chrono::steady_clock::now();
    return uint32_t(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
  }
  static bool stopping() { return false; }
  static inline std::mutex turn;
  struct Guard { std::lock_guard<std::mutex> held{turn}; };
};
// A host has no WLED setup AP.
struct Address {
  static bool isSetupAp(int) { return false; }
};
struct Files {
  std::string at;
  Load load(RosterRecord& out) {
    std::ifstream in(at + "/phones", std::ios::binary);
    if (!in) return Load::Empty;
    return in.read(reinterpret_cast<char*>(&out), sizeof(out)) ? Load::Found : Load::Failed;
  }
  bool save(const RosterRecord& r) {
    std::ofstream out(at + "/phones", std::ios::binary);
    return bool(out.write(reinterpret_cast<const char*>(&r), sizeof(r)));
  }
};
struct Policy {
  std::string at;
  bool on = false;
  uint8_t passes[32];
  bool apps() const { return on; }
  bool apps(bool v) { on = v; return true; }
  const uint8_t* pass() const { return passes; }
  Cloud cloud() const {
    const bool named = bool(std::ifstream(at + "/label"));
    return {"relay.example.test", 443, named, unsigned(named ? ClaimState::Done : ClaimState::Idle)};
  }
  bool cloud(bool v, const char* label) {
    if (!v) { remove((at + "/label").c_str()); return true; }
    return label ? bool(std::ofstream(at + "/label") << label) : bool(std::ifstream(at + "/label"));
  }
};
struct Relay {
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
  bool fetchBody(const Sealed& s) { return send("GET", std::string("body/") + s.id, ""); }
  bool startReply(const Sealed& s, unsigned status) {
    return send("POST", std::string("reply/") + s.id, "X-MCO-Status: " + std::to_string(status) +
        "\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n");
  }
  bool receive(Response& response) {
    char c;
    while (!response.complete()) if (read(&c, 1) != 1 || !response.feed(&c, 1)) return false;
    return true;
  }
  bool ok() { Response r; return receive(r) && !strcmp(r.body(), "OK"); }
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

// Keeps the image in a file. It is named "next" once it would start.
struct Flash {
  std::string at;
  std::ofstream out;
  bool begin(size_t) { out.open(at + "/slot", std::ios::binary | std::ios::trunc); return bool(out); }
  bool write(const uint8_t* data, size_t size) { return bool(out.write(reinterpret_cast<const char*>(data), std::streamsize(size))); }
  bool finish() { out.close(); return !rename((at + "/slot").c_str(), (at + "/next").c_str()); }
  void abort() { out.close(); remove((at + "/slot").c_str()); }
};

int main(int argc, char** argv) {
  if (argc < 5) return 2;
  uint8_t secret[32], pub[32];
  const std::string folder = argv[4];
  std::ifstream saved(folder + "/key", std::ios::binary);
  if (!saved.read(reinterpret_cast<char*>(secret), 32)) {
    if (!OpenSslCrypto::random(secret, 32)) return 3;
    std::ofstream(folder + "/key", std::ios::binary).write(reinterpret_cast<const char*>(secret), 32);
  }
  if (!OpenSslCrypto::base(pub, secret)) return 3;
  Files files{folder};
  Policy policy;
  policy.at = folder;
  std::ifstream known(folder + "/pass", std::ios::binary);
  if (!known.read(reinterpret_cast<char*>(policy.passes), 32)) {
    if (!OpenSslCrypto::random(policy.passes, 32)) return 3;
    std::ofstream(folder + "/pass", std::ios::binary).write(reinterpret_cast<const char*>(policy.passes), 32);
  }
  Roster<Files> roster(files);
  const bool relayed = !strcmp(argv[1], "relay");
  if (!roster.begin(argc > 5 && !relayed, 0)) return 4;
  Local local{std::atoi(argv[2])};
  static SecureBuffers buffers;
  Flash flash{folder, {}};
  uint8_t home[32];
  const Part place[] = {{reinterpret_cast<const uint8_t*>("relay.example.test:443"), 22}};
  if (!OpenSslCrypto::hash(home, place, 1)) return 3;
  uint8_t keys[2][65] = {};
  std::ifstream trusted(folder + "/keys", std::ios::binary);
  trusted.read(reinterpret_cast<char*>(keys), sizeof(keys));
  SecureBox<BoxWire, Local, OpenSslCrypto, Files, Policy, Flash> box(roster, policy, flash,
      UpdateRules{"esp32dev_8M", 2, keys, 2097152, home}, false);
  if (relayed) {
    if (argc != 7) return 2;
    Relay relay{argv[3], argv[5]};
    std::string label;
    std::ifstream(folder + "/label") >> label;
    uint8_t mine[32];
    memcpy(mine, pub, 32);
    char key[44];
    tokenText(mine, key);
    static RemoteBox<Relay, OpenSslCrypto> remote;
    TunnelGate gate;
    uint32_t listed = 0;
    // On the board the claim has a connection of its own. Here "close" is
    // left to the test, which sends it over a separate one.
    if (!label.empty() && std::getenv("MCO_CLAIM")) {
      char line[640];
      const int n = Claim::locked(line, sizeof(line), argv[3], "relay.example.test", 443, argv[5], label.c_str(), key);
      Head head;
      if (!n || !relay.write(line, size_t(n))) return 21;
      while (!head.complete()) {
        const int got = relay.read(head.space(), head.room());
        if (got <= 0 || !head.advance(size_t(got))) return 22;
      }
      return 100 + int(claimResult(head.status));
    }
    // The home port stays open next to it, as on the board.
    SecureServer<Clock, Address, Local, OpenSslCrypto, Files, Policy, Flash> atHome(box, local, buffers);
    if (!atHome.begin(uint16_t(std::atoi(argv[6])))) return 5;
    std::thread([&] { for (;;) atHome.step(secret, pub, argv[3], uint32_t(time(nullptr))); }).detach();
    for (;;) {
      char list[passListSize];
      bool changed;
      {
        Clock::Guard guard;
        changed = listed != roster.revision();
        listed = roster.revision();
        if (changed && !passList<OpenSslCrypto>(list, sizeof(list), roster, policy.pass())) return 5;
      }
      if (changed) {
        if (
            !relay.send("POST", "phones", "Content-Type: application/json\r\nContent-Length: " +
                std::to_string(strlen(list)) + "\r\n") || !relay.write(list, strlen(list)) || !relay.ok()) return 5;
      }
      if (!relay.send("GET", "poll", "X-MCO-Sealed: 1\r\n")) return 0;
      Response response;
      if (!relay.receive(response)) return 0; // relay stopped
      if (!strcmp(response.body(), "WAIT")) continue;
      Sealed s;
      const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()).count();
      if (!parseSealed(response.body(), response.size(), s) || !gate.accept(s.until, uint64_t(now))) return 6;
      bool good;
      {
        Clock::Guard guard;
        good = remote.exchange(s, relay, box, local, buffers, secret, pub, argv[3], uint32_t(time(nullptr)), Clock::uptime());
      }
      if (!good || !relay.ok()) return 7;
    }
  }
  SecureServer<Clock, Address, Local, OpenSslCrypto, Files, Policy, Flash> server(box, local, buffers);
  if (!server.begin(uint16_t(std::atoi(argv[1])))) return 5;
  printf("box ");
  for (uint8_t b : pub) printf("%02x", b);
  printf("\n");
  fflush(stdout);
  for (;;) {
    server.step(secret, pub, argv[3], uint32_t(time(nullptr)));
    box.tick(Clock::uptime());
  }
}
