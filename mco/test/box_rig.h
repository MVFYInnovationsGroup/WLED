// SPDX-License-Identifier: EUPL-1.2
#pragma once
// A box on the host and a phone that talks to it, small on purpose: shared
// by the tests that drive SecureBox through real sessions.
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include "openssl_crypto.h"
#include "SecureBox.h"

#ifdef MCO_TEST_MBEDTLS
#include "NoiseCrypto.h"
#endif

using namespace mco_power;
#ifdef MCO_TEST_MBEDTLS
using C = MbedCrypto; // what the box uses
#else
using C = OpenSslCrypto;
#endif
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

struct Flash {
  RosterRecord kept{};
  bool written = false;
  int saves = 0;
  Load load(RosterRecord& out) { if (!written) return Load::Empty; out = kept; return Load::Found; }
  bool save(const RosterRecord& r) { kept = r; written = true; ++saves; return true; }
};
struct Policy {
  bool on = false;
  bool apps() const { return on; }
  bool apps(bool v) { on = v; return true; }
  uint8_t passes[32] = {7};
  bool usable = true, online = false;
  std::string label;
  const uint8_t* pass() const { return usable ? passes : nullptr; }
  Cloud cloud() const { return {"cloud.example", 443, online, unsigned(online ? 2 : 0)}; }
  bool cloud(bool v, const char* text) {
    if (text) label = text;
    if (v && label.empty()) return false;
    online = v;
    return true;
  }
};
// One end of a connection, a few bytes at a time.
struct Wire {
  std::string in, out;
  size_t at = 0, step = 11;
  int read(char* to, size_t size) {
    size_t n = std::min({size, step, in.size() - at});
    memcpy(to, in.data() + at, n);
    at += n;
    return int(n);
  }
  bool write(const char* from, size_t size) { out.append(from, size); return true; }
  void allow(uint32_t) {}
};
struct Slot {
  std::string image, next;
  bool open = false, full = false;
  int aborts = 0;
  bool begin(size_t) { image.clear(); return open = true; }
  bool write(const uint8_t* d, size_t n) { CHECK(open); image.append((const char*)d, n); return !full; }
  bool finish() { CHECK(open); open = false; next = image; return true; }
  void abort() { open = false; ++aborts; }
};
struct Wled {
  std::string answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
  std::vector<std::string> asked;
  size_t at = 0;
  bool down = false;
  bool open() { if (down) return false; asked.push_back(""); at = 0; return true; }
  void close() {}
  bool write(const char* p, size_t n) { asked.back().append(p, n); return true; }
  int read(char* to, size_t size) {
    size_t n = std::min({size, size_t(700), answer.size() - at});
    memcpy(to, answer.data() + at, n);
    at += n;
    return int(n);
  }
};
using Box = SecureBox<Wire, Wled, C, Flash, Policy, Slot>;
using Session = SecureSession<Wire, C>;

struct Pair {
  uint8_t secret[32], pub[32];
  Pair() { CHECK(C::random(secret, 32) && C::base(pub, secret)); }
};

// The phone's side, small on purpose. The app's own client is checked against
// this box in secure_box_probe.dart.
struct Phone_ {
  const Pair& me;
  Cipher<C> send, receive;
  uint8_t status = 9;
  struct State {
    uint8_t chain[32], hash[32];
    Cipher<C> cipher;
    void mixHash(const uint8_t* d, size_t n) { const Part p[] = {{hash, 32}, {d, n}}; uint8_t o[32]; C::hash(o, p, 2); memcpy(hash, o, 32); }
    void derive(const uint8_t* in, size_t n, uint8_t (*out)[32], int count) {
      uint8_t t[32]; const Part p[] = {{in, n}}; C::hmac(t, chain, p, 1);
      for (int i = 0; i < count; ++i) { uint8_t x = uint8_t(i + 1); const Part q[] = {{i ? out[i - 1] : nullptr, i ? size_t(32) : 0}, {&x, 1}}; C::hmac(out[i], t, q, 2); }
    }
    void mixKey(const uint8_t* in, size_t n) { uint8_t o[2][32]; derive(in, n, o, 2); memcpy(chain, o[0], 32); cipher.set(o[1]); }
    void mixDh(const uint8_t* s, const uint8_t* p) { uint8_t o[32]; C::dh(o, s, p); mixKey(o, 32); }
    std::string seal(const uint8_t* d, size_t n) { std::string o(n + 16, 0); uint8_t h[32]; memcpy(h, hash, 32); CHECK(cipher.seal(h, 32, d, n, (uint8_t*)&o[0])); mixHash((uint8_t*)o.data(), o.size()); return o; }
  } s;
  Pair e;
  const uint8_t* psk = nullptr;
  explicit Phone_(const Pair& p) : me(p) {}
  std::string hello(const uint8_t* box, const char* mac, const uint8_t* invitation = nullptr) {
    psk = invitation;
    const char* name = psk ? "Noise_IKpsk2_25519_AESGCM_SHA256" : "Noise_IK_25519_AESGCM_SHA256";
    memset(s.hash, 0, 32); memcpy(s.hash, name, strlen(name)); memcpy(s.chain, s.hash, 32);
    const std::string pro = std::string("mco/1 ") + mac;
    s.mixHash((const uint8_t*)pro.data(), pro.size()); s.mixHash(box, 32); s.mixHash(e.pub, 32);
    if (psk) s.mixKey(e.pub, 32);
    s.mixDh(e.secret, box);
    std::string m((char*)e.pub, 32);
    m += s.seal(me.pub, 32);
    s.mixDh(me.secret, box);
    m += s.seal(nullptr, 0);
    return std::string(1, psk ? 2 : 1) + std::string(1, 0) + char(m.size()) + m;
  }
  bool finish(const std::string& r) {
    if (r.size() != 3 + 49 || uint8_t(r[0]) != 0x81) return false;
    const uint8_t* m = (const uint8_t*)r.data() + 3;
    s.mixHash(m, 32);
    if (psk) s.mixKey(m, 32);
    s.mixDh(e.secret, m); s.mixDh(me.secret, m);
    if (psk) { uint8_t o[3][32]; s.derive(psk, 32, o, 3); memcpy(s.chain, o[0], 32); s.mixHash(o[1], 32); s.cipher.set(o[2]); }
    uint8_t text[17];
    if (!s.cipher.open(s.hash, 32, m + 32, 17, text)) return false;
    status = text[0];
    uint8_t k[2][32]; s.derive(nullptr, 0, k, 2); send.set(k[0]); receive.set(k[1]);
    return true;
  }
  std::string record(const std::string& data, bool last) {
    std::string t = char(last ? 2 : 1) + data, o(t.size() + 16, 0);
    const uint8_t head[2] = {uint8_t(o.size() >> 8), uint8_t(o.size())};
    CHECK(send.seal(head, 2, (uint8_t*)t.data(), t.size(), (uint8_t*)&o[0]));
    return std::string((const char*)head, 2) + o;
  }
  std::string ask(const std::string& method, const std::string& path, const std::string& body = "", const std::string& type = "") {
    std::string all = record(method + " " + path + " " + std::to_string(body.size()) + (type.empty() ? "" : " " + type), body.empty());
    for (size_t i = 0; i < body.size(); i += 1000) all += record(body.substr(i, 1000), i + 1000 >= body.size());
    return all;
  }
  // Status and body, or 0 when the reply is not whole.
  int reply(const std::string& r, std::string& body) {
    size_t at = 0; int code = 0; bool first = true, last = false;
    body.clear();
    while (at < r.size()) {
      if (last || r.size() - at < 2) return 0;
      const size_t n = uint8_t(r[at]) << 8 | uint8_t(r[at + 1]);
      if (r.size() - at - 2 < n) return 0;
      std::string t(n, 0);
      if (!receive.open((const uint8_t*)&r[at], 2, (const uint8_t*)&r[at + 2], n, (uint8_t*)&t[0])) return 0;
      at += 2 + n;
      last = t[0] == 2;
      t = t.substr(1, n - 17);
      if (first) code = atoi(t.c_str()); else body += t;
      first = false;
    }
    return last ? code : 0;
  }
};

// Signs releases the way cloud/power/box-update.mjs does.
struct Signer {
  EVP_PKEY* key = EVP_EC_gen("P-256");
  uint8_t pub[65];
  Signer() { size_t n = 0; CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, pub, 65, &n) == 1 && n == 65); }
  ~Signer() { EVP_PKEY_free(key); }
  std::string release(const std::string& image, const char* board = "esp32dev_8M", uint32_t security = 5, uint8_t id = 0,
                      const std::string& server = "relay.example.test:443") const {
    std::string h = "MCOBOX2\n";
    const auto pad = [](std::string t, size_t n) { t.resize(n, 0); return t; };
    const auto number = [](uint32_t v) { return std::string{char(v >> 24), char(v >> 16), char(v >> 8), char(v)}; };
    uint8_t digest[32];
    EVP_Digest(image.data(), image.size(), digest, nullptr, EVP_sha256(), nullptr);
    h += pad(board, 32) + number(security) + pad("17.0.0-mco", 32) + number(uint32_t(image.size())) + std::string((char*)digest, 32) + std::string{char(id), 0, 0, 0};
    EVP_Digest(server.data(), server.size(), digest, nullptr, EVP_sha256(), nullptr);
    h += std::string((char*)digest, 32);
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    uint8_t der[80]; size_t n = sizeof(der);
    CHECK(EVP_DigestSignInit(c, nullptr, EVP_sha256(), nullptr, key) == 1 && EVP_DigestSign(c, der, &n, (const uint8_t*)h.data(), h.size()) == 1);
    EVP_MD_CTX_free(c);
    const uint8_t* p = der;
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, long(n));
    uint8_t raw[64];
    BN_bn2binpad(ECDSA_SIG_get0_r(sig), raw, 32); BN_bn2binpad(ECDSA_SIG_get0_s(sig), raw + 32, 32);
    ECDSA_SIG_free(sig);
    return h + std::string((char*)raw, 64);
  }
};

// SHA-256 of the server this box is registered with.
struct Server {
  uint8_t hash[32];
  Server() { EVP_Digest("relay.example.test:443", 22, hash, nullptr, EVP_sha256(), nullptr); }
} homeServer;

struct Rig {
  Flash flash;
  Policy policy;
  Roster<Flash> roster{flash};
  Slot slot;
  Signer main, spare, other;
  uint8_t keys[2][65];
  Box box;
  Pair id;
  Wled wled;
  SecureBuffers* b = new SecureBuffers;
  Moment now{1800000000, 1000, false};
  const char* mac = "aabbccdd0011";
  // A box whose image has this security version, or whose floor is that
  // when it runs below it (SecurityFloor).
  explicit Rig(uint32_t security = 5, bool updateNeeded = false)
      : box{roster, policy, slot, UpdateRules{"esp32dev_8M", security, keys, 100000, homeServer.hash}, updateNeeded} {
    memcpy(keys[0], main.pub, 65);
    memcpy(keys[1], spare.pub, 65);
  }
  ~Rig() { delete b; }
};

struct Link {
  Rig& rig;
  Session session;
  Wire wire;
  Phone_ phone;
  std::string body;
  bool alive = false;
  Link(Rig& r, const Pair& who, const uint8_t* invitation = nullptr, const char* mac = nullptr) : rig(r), phone(who) {
    wire.in = phone.hello(r.id.pub, mac ? mac : r.mac, invitation);
    alive = r.box.greet(session, wire, r.id.secret, r.id.pub, r.mac, r.now);
    if (alive) CHECK(phone.finish(wire.out));
    else CHECK(wire.out.empty());
    wire.out.clear();
  }
  int raw(const std::string& bytes) {
    wire.in = bytes; wire.at = 0; wire.out.clear();
    alive = rig.box.serve(session, wire, rig.wled, *rig.b, rig.now);
    return phone.reply(wire.out, body);
  }
  int ask(const std::string& method, const std::string& path, const std::string& b = "", const std::string& type = "") {
    return raw(phone.ask(method, path, b, type));
  }
};
