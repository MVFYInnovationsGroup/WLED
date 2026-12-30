// SPDX-License-Identifier: EUPL-1.2
// mco-test: -lcrypto
// mco-test-mbedtls: -lcrypto
// The box's encrypted port: who gets in, what they may do, and that nothing
// is accepted from anyone else.
#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <string>
#include <vector>
#include "openssl_crypto.h"
#include "RemoteBox.h"
#include "SecureServer.h"
#include "UpdatePause.h"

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
  Box box{roster, policy, slot, UpdateRules{"esp32dev_8M", 5, keys, 100000, homeServer.hash}};
  Pair id;
  Wled wled;
  SecureBuffers* b = new SecureBuffers;
  Moment now{1800000000, 1000, false};
  const char* mac = "aabbccdd0011";
  Rig() { memcpy(keys[0], main.pub, 65); memcpy(keys[1], spare.pub, 65); }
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

// The relay's connection: hands over a body, takes a chunked answer.
struct Courier {
  std::string body, in, out;
  size_t at = 0;
  unsigned status = 0;
  bool cut = false;
  bool fetchBody(const Sealed&) {
    in = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    if (cut) in.resize(in.size() - 5);
    at = 0;
    return true;
  }
  bool startReply(const Sealed&, unsigned s) { CHECK(!status); status = s; return true; }
  int read(char* to, size_t size) {
    size_t n = std::min({size, size_t(900), in.size() - at});
    memcpy(to, in.data() + at, n);
    at += n;
    return int(n);
  }
  bool write(const char* from, size_t size) { out.append(from, size); return true; }
  std::string answer() {
    Chunks c;
    std::string text = out;
    size_t n = 0;
    CHECK(c.feed(&text[0], text.size(), n) && c.done());
    return text.substr(0, n);
  }
};

static void remoteTests() {
  Flash flash;
  Policy policy;
  Roster<Flash> roster{flash};
  Slot slot;
  uint8_t keys[2][65] = {};
  SecureBox<BoxWire, Wled, C, Flash, Policy, Slot> box{roster, policy, slot, UpdateRules{"esp32dev_8M", 5, keys, 100000, homeServer.hash}};
  Pair id, primary, wife, thief;
  Wled wled;
  static SecureBuffers b;
  static RemoteBox<Courier, C> remote;
  const char* mac = "aabbccdd0011";
  uint32_t uptime = 1000;
  CHECK(roster.begin(true, 0) && roster.arm(primary.pub, uptime) == Change::Done && roster.begin(true, 0) &&
        roster.claim(primary.pub, "Owner", 5, 1, uptime) == Change::Done);

  struct Got { unsigned status; std::string bytes; bool usable; };
  const auto send = [&](char channel, const std::string& bytes, bool cut = false) {
    const std::string line = std::string(32, 'a') + " SEAL " + std::string(32, channel) + " " + std::to_string(bytes.size()) + " 1800000000000";
    Sealed s;
    CHECK(parseSealed(line.data(), line.size(), s));
    Courier c;
    c.body = bytes;
    c.cut = cut;
    const bool usable = remote.exchange(s, c, box, wled, b, id.secret, id.pub, mac, 1800000000, uptime);
    return Got{c.status, usable ? c.answer() : "", usable};
  };
  const auto open = [&](Phone_& p, char channel) {
    const Got g = send(channel, p.hello(id.pub, mac));
    return g.usable && g.status == 200 && p.finish(g.bytes);
  };
  std::string body;
  const auto ask = [&](Phone_& p, char channel, const std::string& method, const std::string& path, const std::string& data = "") {
    const Got g = send(channel, p.ask(method, path, data));
    CHECK(g.usable);
    return g.status == 200 ? p.reply(g.bytes, body) : -int(g.status);
  };

  Phone_ owner(primary);
  CHECK(open(owner, '1') && owner.status == uint8_t(Access::Owner));
  const std::string info = "{\"mac\":\"aabbccdd0011\",\"wifi\":{\"bssid\":\"secret\"}}";
  wled.answer = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(info.size()) + "\r\n\r\n" + info;
  // The limits for away stay, even for an owner inside a sealed session.
  CHECK(ask(owner, '1', "GET", "/json/info") == 200 && body.find("secret") == std::string::npos && body.find("******") != std::string::npos);
  for (const char* path : {"/settings/wifi", "/edit", "/reset", "/win"}) CHECK(ask(owner, '1', "GET", path) == int(refusedStatus));
  CHECK(ask(owner, '1', "POST", "/json/state", "{\"rb\":true}") == int(refusedStatus));
  wled.answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
  const std::string large = "{\"seg\":[" + std::string(16300, ' ') + "]}";
  CHECK(ask(owner, '1', "POST", "/json/state", large) == 200 && wled.asked.back().find(large) != std::string::npos);
  for (const char* only : {"arm", "claim", "release", "apps", "update"}) CHECK(ask(owner, '1', "MCO", only, std::string(1, 1)) == 403);
  CHECK(ask(owner, '1', "MCO", "cloud", std::string(1, 0)) == 403 && roster.count() == 1 && !policy.on);
  // Nothing sent twice does anything twice, and it ends the session.
  const std::string on = owner.ask("POST", "/json/state", "{\"on\":true}");
  CHECK(send('1', on).status == 200);
  size_t asked = wled.asked.size();
  CHECK(send('1', on).status == 410 && wled.asked.size() == asked);
  CHECK(ask(owner, '1', "GET", "/json/info") == -410);
  // A recorded greeting opens a session its sender cannot use.
  Phone_ again(primary);
  const std::string hello = again.hello(id.pub, mac);
  CHECK(send('2', hello).status == 200 && send('3', hello).status == 200);
  CHECK(send('3', std::string("\0\x20", 2) + std::string(32, 'x')).status == 410 && wled.asked.size() == asked);
  // One changed bit, a cut body, or two messages in one exchange.
  Phone_ careful(primary);
  CHECK(open(careful, '4'));
  std::string bent = careful.ask("POST", "/json/state", "{\"on\":true}");
  bent[bent.size() / 2] ^= 1;
  CHECK(send('4', bent).status == 410 && wled.asked.size() == asked);
  Phone_ slow(primary);
  CHECK(open(slow, '5') && !send('5', slow.ask("POST", "/json/state", "{\"on\":true}"), true).usable);
  // WLED acts on a whole body only, and never got one.
  CHECK(wled.asked.back().find("true}") == std::string::npos);
  Phone_ greedy(primary);
  CHECK(open(greedy, '6'));
  CHECK(send('6', greedy.ask("GET", "/json/info") + greedy.ask("GET", "/json/info")).usable);
  CHECK(ask(greedy, '6', "GET", "/json/info") == -410);
  // A session left alone for too long is gone.
  Phone_ idle(primary);
  CHECK(open(idle, '7'));
  uptime += 90000;
  CHECK(ask(idle, '7', "GET", "/json/info") == -410);
  // Strangers get no further than at home.
  Phone_ stranger(thief);
  asked = wled.asked.size();
  CHECK(open(stranger, '8') && stranger.status == uint8_t(Access::Unknown));
  CHECK(ask(stranger, '8', "GET", "/json/info") == 403 && ask(stranger, '8', "MCO", "cloud") == 403 && wled.asked.size() == asked);
  // Not a message of ours at all.
  CHECK(send('9', "hello").status == 410);
  for (const char* bad : {"", "aa SEAL bb 5 1800000000000"}) { Sealed s; CHECK(!parseSealed(bad, strlen(bad), s)); }

  // The pass matches the list the box sends, and follows the phone list.
  char list[passListSize], pass[44];
  Phone_ boss(primary);
  CHECK(open(boss, 'a') && ask(boss, 'a', "MCO", "cloud") == 200);
  CHECK(relayPass<C>(pass, policy.passes, primary.pub) && strlen(pass) == 43 && body.find(std::string("\"pass\":\"") + pass) != std::string::npos);
  const auto listed = [&](const Pair& p) {
    CHECK(relayPass<C>(pass, policy.passes, p.pub));
    uint8_t h[32];
    const Part text[] = {{(const uint8_t*)pass, 43}};
    CHECK(C::hash(h, text, 1) && passList<C>(list, sizeof(list), roster, policy.passes));
    char hex[65];
    for (int i = 0; i < 32; ++i) snprintf(hex + 2 * i, 3, "%02x", h[i]);
    CHECK(!strstr(list, pass));
    return strstr(list, hex) != nullptr;
  };
  const uint32_t before = roster.revision();
  CHECK(listed(primary) && !listed(wife) && roster.add(wife.pub, "Wife", 4, false, 1) == Change::Done && listed(wife) && roster.revision() != before);
  CHECK(ask(boss, 'a', "MCO", "remove", std::string((const char*)wife.pub, 32)) == 200 && !listed(wife));
  while (roster.count() < maxAdded) { Pair p; CHECK(roster.add(p.pub, "Phone", 5, false, 1) == Change::Done); }
  // Invitations leave the last place to a recovery, which takes it. The
  // invitation names no phone, so the phone that redeems it is counted then.
  CHECK(ask(boss, 'a', "MCO", "invite", std::string(1, 0) + std::string(32, 'k') + "Guest") == 200);
  Pair last;
  CHECK(roster.arm(last.pub, uptime) == Change::Done && roster.begin(true, powerOnsToRecover) &&
        roster.claim(last.pub, "Phone", 5, 1, uptime) == Change::Done && roster.count() == maxPhones);
  CHECK(listed(primary) && strlen(list) + 1 <= sizeof(list) && list[strlen(list) - 1] == '}');
}

static std::string key(const Pair& p) { return std::string((const char*)p.pub, 32); }

static size_t occurrences(const std::string& text, const std::string& part) {
  size_t n = 0;
  for (size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + 1)) ++n;
  return n;
}

// At 11 phones an invitation adds nobody new, but an owner's invitation still
// makes a phone on the list an owner.
static void invite_at_eleven_promotes_and_confirms() {
  const auto invite = [](const uint8_t* secret, bool owner, const std::string& name) {
    return std::string(1, owner) + std::string((const char*)secret, 32) + name;
  };
  Rig rig;
  Pair primary, member, stranger, newcomer;
  uint8_t code[32];
  C::random(code, 32);
  CHECK(rig.roster.begin(true, 0) && rig.roster.arm(primary.pub, rig.now.uptime) == Change::Done && rig.roster.begin(true, 0) &&
        rig.roster.claim(primary.pub, "Owner", 5, 1, rig.now.uptime) == Change::Done);
  CHECK(rig.roster.add(member.pub, "Member", 6, false, 1) == Change::Done);
  while (rig.roster.count() < maxAdded) { Pair p; CHECK(rig.roster.add(p.pub, "Phone", 5, false, 1) == Change::Done); }
  Link owner(rig, primary);
  // A new phone finds no place, and the invitation stays open.
  CHECK(owner.ask("MCO", "invite", invite(code, false, "Guest")) == 200);
  {
    Link l(rig, stranger, code);
    CHECK(l.alive && l.ask("MCO", "phones") == 507 && !l.alive && rig.roster.count() == maxAdded && !rig.roster.find(stranger.pub));
  }
  // A member scanning an owner's invitation becomes an owner.
  CHECK(owner.ask("MCO", "invite", invite(code, true, "Member")) == 200);
  {
    Link l(rig, member, code);
    CHECK(l.alive && l.ask("MCO", "phones") == 200 && rig.roster.count() == maxAdded && rig.roster.find(member.pub)->owner == 1);
  }
  // A recovery takes the twelfth place. An owner confirms the new owner at
  // once with an owner's invitation, and the handover ends with everyone kept.
  CHECK(Link(rig, newcomer).ask("MCO", "arm") == 200 && rig.roster.begin(true, powerOnsToRecover));
  CHECK(Link(rig, newcomer).ask("MCO", "claim", "New") == 200 && rig.roster.count() == maxPhones && rig.roster.handingOver());
  Link again(rig, primary);
  CHECK(again.ask("MCO", "invite", invite(code, true, "New")) == 200);
  {
    Link l(rig, newcomer, code);
    CHECK(l.alive && l.ask("MCO", "phones") == 200 && rig.roster.find(newcomer.pub)->owner == 1 && !rig.roster.handingOver());
  }
  rig.box.tick(rig.now.uptime + Roster<Flash>::handoverMillis);
  CHECK(rig.roster.count() == maxPhones && rig.roster.find(primary.pub)->owner == 1 && Link(rig, newcomer).phone.status == uint8_t(Access::Owner));
}

// Who may arm, and what a recovery leaves the owners it finds.
static void armAndRecoveryTests() {
  Rig rig;
  Pair installer, stranger, newcomer, wife;
  CHECK(rig.roster.begin(true, 0));
  {
    // A stranger on the Wi-Fi arms first. The installer hears so, and the
    // power cycle that follows gives the box to nobody.
    Link s(rig, stranger), i(rig, installer);
    CHECK(s.ask("MCO", "arm") == 200 && i.ask("MCO", "arm") == 409);
    CHECK(s.ask("MCO", "arm") == 429); // the same phone within 30 s
    CHECK(rig.roster.begin(true, 0));
    CHECK(s.ask("MCO", "claim", "Thief") == 403 && i.ask("MCO", "claim", "Installer") == 403 && rig.roster.count() == 0);
  }
  {
    // Twelve arm writes in a start, then 429 for every phone until the next.
    for (int n = 0; n < Roster<Flash>::armBudget / 2; ++n) {
      Pair p;
      CHECK(Link(rig, p).ask("MCO", "arm") == 200);
      rig.now.uptime += 300000;
      rig.box.tick(rig.now.uptime);
      CHECK(!rig.flash.kept.isArmed);
    }
    Link i(rig, installer);
    const int saves = rig.flash.saves;
    CHECK(i.ask("MCO", "arm") == 429 && rig.flash.saves == saves);
    CHECK(rig.roster.begin(true, 0) && i.ask("MCO", "arm") == 200);
    CHECK(rig.roster.begin(true, 0) && i.ask("MCO", "claim", "Installer") == 200 && rig.roster.find(installer.pub)->owner == 1);
    CHECK(rig.roster.add(wife.pub, "Wife", 4, false, 1) == Change::Done);
    CHECK(i.ask("MCO", "apps", std::string(1, 1)) == 200 && rig.policy.on);
  }
  Link i(rig, installer), n(rig, newcomer);
  const auto recover = [&] {
    CHECK(n.ask("MCO", "arm") == 200);
    // One power-on opens an owned box no more.
    CHECK(rig.roster.begin(true, 0) && n.ask("MCO", "claim", "New") == 403);
    CHECK(rig.roster.begin(true, powerOnsToRecover) && n.ask("MCO", "claim", "New") == 200);
  };
  recover();
  // The owners and their settings stay through the handover.
  CHECK(rig.roster.count() == 3 && rig.policy.on && i.ask("MCO", "phones") == 200);
  // Not an owner yet, as its access says.
  CHECK(i.body.find("\"name\":\"New\",\"owner\":false,\"added\":1800000000,\"since\":1800000000,\"pending\":true}") != std::string::npos);
  CHECK(i.body.find("\"name\":\"Installer\",\"owner\":true,\"added\":1800000000,\"since\":1800000000}") != std::string::npos);
  CHECK(i.body.find("\"name\":\"Wife\",\"owner\":false,\"added\":1,\"since\":1}") != std::string::npos);
  CHECK(occurrences(i.body, "pending") == 1);
  // Until it ends, the new owner has a guest's rights.
  CHECK(n.ask("MCO", "phones") == 200 && n.ask("MCO", "apps", std::string(1, 0)) == 403 && rig.policy.on);
  CHECK(n.ask("MCO", "remove", key(installer)) == 403 && n.ask("MCO", "release") == 403 && n.ask("MCO", "invite") == 403);
  CHECK(n.ask("MCO", "arm") == 409);
  // An owner who still has a phone says no.
  CHECK(i.ask("MCO", "remove", key(newcomer)) == 200 && rig.roster.count() == 2 && n.ask("GET", "/json/state") == 403);
  rig.box.tick(rig.now.uptime + Roster<Flash>::handoverMillis);
  CHECK(rig.roster.find(installer.pub) && rig.policy.on);
  // Nobody says no: once the handover is over the new owner is the only phone,
  // and decides about apps and the cloud afresh.
  rig.now.uptime += 30000; // one arm per phone per 30 s
  recover();
  const uint32_t claimed = rig.now.uptime;
  rig.box.tick(claimed + Roster<Flash>::handoverMillis - 1);
  CHECK(rig.roster.count() == 3 && rig.policy.on);
  rig.box.tick(claimed + Roster<Flash>::handoverMillis);
  CHECK(rig.roster.count() == 1 && !rig.policy.on && !rig.policy.online && i.ask("MCO", "phones") == 403);
  CHECK(n.ask("MCO", "phones") == 200 && n.body.find("\"name\":\"New\",\"owner\":true") != std::string::npos);
  CHECK(occurrences(n.body, "pending") == 0 && n.ask("MCO", "apps", std::string(1, 1)) == 200);
}

// An invited phone joins at home only, as every other home-only command.
static void invited_away_refused() {
  Rig rig;
  Pair owner, guest;
  CHECK(rig.roster.begin(true, 0) && rig.roster.arm(owner.pub, 1000) == Change::Done && rig.roster.begin(true, 0) &&
        rig.roster.claim(owner.pub, "Owner", 5, 1, 1000) == Change::Done);
  uint8_t code[32];
  CHECK(C::random(code, 32));
  Link o(rig, owner);
  CHECK(o.ask("MCO", "invite", std::string(1, 0) + std::string((const char*)code, 32) + "Guest") == 200);
  rig.now.away = true;
  {
    Link away(rig, guest, code);
    CHECK(away.alive && away.phone.status == uint8_t(Access::Invited));
    CHECK(away.ask("MCO", "phones") == 403 && away.ask("GET", "/json/state") == 403);
    CHECK(away.ask("POST", "/json/state", "{\"on\":true}") == 403 && away.ask("MCO", "leave") == 403);
    CHECK(rig.roster.count() == 1 && !rig.roster.find(guest.pub) && rig.wled.asked.empty());
  }
  rig.now.away = false;
  // The invitation is still open for the home network.
  Link home(rig, guest, code);
  CHECK(home.ask("MCO", "phones") == 200 && rig.roster.count() == 2 && rig.roster.find(guest.pub));
}

// The port itself, on loopback, with a clock and a network the test sets.
struct TestClock {
  static inline uint32_t now = 1000;
  static uint32_t uptime() { return now; }
  static bool stopping() { return false; }
  static inline int guards = 0;  // how often the port took the box
  struct Guard { Guard() { ++guards; } };
};
struct TestAddress {
  static inline bool setupAp = false;
  static bool isSetupAp(int) { return setupAp; }
};
struct PortRig {
  Flash flash;
  Policy policy;
  Roster<Flash> roster{flash};
  Slot slot;
  uint8_t keys[2][65] = {};
  SecureBox<BoxWire, Wled, C, Flash, Policy, Slot> box{roster, policy, slot, UpdateRules{"esp32dev_8M", 5, keys, 100000, homeServer.hash}};
  Pair id, owner;
  Wled wled;
  SecureBuffers* b = new SecureBuffers;
  SecureServer<TestClock, TestAddress, Wled, C, Flash, Policy, Slot> server{box, wled, *b};
  const char* mac = "aabbccdd0011";
  PortRig() {
    CHECK(roster.begin(true, 0) && roster.arm(owner.pub, 1000) == Change::Done && roster.begin(true, 0) &&
          roster.claim(owner.pub, "Owner", 5, 1, 1000) == Change::Done && server.begin(0) && server.port());
  }
  ~PortRig() { server.stop(); delete b; }
  // Up to 200 ms of the box's loop.
  void step() { server.step(id.secret, id.pub, mac, 1800000000); }
};
// A phone's connection to the port.
struct Dial {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  Phone_ phone;
  Dial(PortRig& rig, const Pair& who) : phone(who) {
    sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_port = htons(rig.server.port());
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    timeval wait{2, 0};
    CHECK(fd >= 0 && connect(fd, reinterpret_cast<sockaddr*>(&at), sizeof(at)) == 0 &&
          setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait)) == 0);
    const std::string hello = phone.hello(rig.id.pub, rig.mac);
    CHECK(::send(fd, hello.data(), hello.size(), 0) == ssize_t(hello.size()));
  }
  ~Dial() { ::close(fd); }
  // The box's half of the handshake.
  bool greeted() {
    std::string reply(3 + 49, 0);
    for (size_t at = 0; at < reply.size();) {
      const ssize_t n = recv(fd, &reply[at], reply.size() - at, 0);
      if (n <= 0) return false;
      at += size_t(n);
    }
    return phone.finish(reply);
  }
  // The box closed the connection, waiting up to 2 s.
  bool closed() {
    char c;
    const ssize_t n = recv(fd, &c, 1, 0);
    return n == 0 || (n < 0 && errno == ECONNRESET);
  }
  // Nothing to read, and not closed.
  bool open() {
    char c;
    const ssize_t n = recv(fd, &c, 1, MSG_DONTWAIT);
    return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
  }
};

static void accept_on_setup_ap_is_closed() {
  PortRig rig;
  // A box that started without Wi-Fi opens WLED's setup AP. Nothing on it
  // reaches this port, not even an owner's phone.
  TestAddress::setupAp = true;
  {
    Dial d(rig, rig.owner);
    rig.step();
    CHECK(d.closed());
  }
  TestAddress::setupAp = false;
  Dial d(rig, rig.owner);
  rig.step();
  rig.step();
  CHECK(d.greeted() && d.phone.status == uint8_t(Access::Owner) && d.open());
  // WLED keeps the AP up beside the home network when told to (const.h:293,
  // wled.cpp:1136), and the box answers on either address to a phone on
  // either network. A phone on the AP is refused at both of the box's
  // addresses; one on the home network is not.
  const uint32_t ap = inet_addr("4.3.2.1"), mask = inet_addr("255.255.255.0"); // wled.cpp:754
  const uint32_t home = inet_addr("192.168.1.40"), onAp = inet_addr("4.3.2.7"), atHome = inet_addr("192.168.1.9");
  CHECK(viaSetupAp({true, ap, onAp, ap, mask}));
  CHECK(viaSetupAp({true, home, onAp, ap, mask}));
  CHECK(viaSetupAp({true, ap, atHome, ap, mask}));
  CHECK(!viaSetupAp({true, home, atHome, ap, mask}));
  // No AP running: nobody is on it.
  CHECK(!viaSetupAp({true, home, atHome, 0, 0}) && !viaSetupAp({true, home, onAp, 0, 0}));
  // Addresses it could not read close the connection.
  CHECK(viaSetupAp({false, home, atHome, ap, mask}) && viaSetupAp({false, home, atHome, 0, 0}));
}

static void same_phone_replaces_its_older_session() {
  PortRig rig;
  Pair wife, son, guest;
  for (const Pair* p : {&wife, &son, &guest}) CHECK(rig.roster.add(p->pub, "Phone", 5, false, 2) == Change::Done);
  Dial first(rig, rig.owner);
  rig.step();
  rig.step();
  CHECK(first.greeted() && first.open());
  // The owner's phone comes back on a new connection, as after a network
  // change: the new one takes over, and the old one closes.
  Dial again(rig, rig.owner);
  rig.step();
  rig.step();
  CHECK(again.greeted() && again.phone.status == uint8_t(Access::Owner) && first.closed());
  // So the three others still all find a place.
  Dial b(rig, wife);
  rig.step();
  rig.step();
  Dial c(rig, son);
  rig.step();
  rig.step();
  Dial d(rig, guest);
  rig.step();
  rig.step();
  CHECK(b.greeted() && c.greeted() && d.greeted() && d.phone.status == uint8_t(Access::Member));
  CHECK(again.open() && b.open() && c.open() && d.open());
}

static void waiting_takes_no_lock() {
  // The relay's worker shares the box. The port takes it only to answer a
  // phone, never to wait or to take a connection.
  PortRig rig;
  Pair stranger;
  Dial d(rig, rig.owner);
  rig.step();
  rig.step();
  CHECK(d.greeted());
  TestClock::guards = 0;
  for (int i = 0; i < 3; ++i) rig.step();
  Dial e(rig, stranger);
  rig.step();
  CHECK(TestClock::guards == 0 && d.open());
  rig.step();
  CHECK(TestClock::guards == 1 && e.greeted() && e.phone.status == uint8_t(Access::Unknown));
}

static void four_roster_sessions_refuse_stranger() {
  const SlotView phones[4] = {{true, Peer::Roster, 0}, {true, Peer::Roster, 89999}, {true, Peer::Roster, 5}, {true, Peer::Roster, 40000}};
  CHECK(pickSlot(phones) == -1);
  PortRig rig;
  Pair wife, son, guest, thief;
  for (const Pair* p : {&wife, &son, &guest}) CHECK(rig.roster.add(p->pub, "Phone", 5, false, 2) == Change::Done);
  // The port takes two connections waiting at a time, as on the board.
  Dial a(rig, rig.owner);
  rig.step();
  Dial b(rig, wife);
  rig.step();
  Dial c(rig, son);
  rig.step();
  Dial d(rig, guest);
  rig.step();
  rig.step();
  CHECK(a.greeted() && b.greeted() && c.greeted() && d.greeted() && d.phone.status == uint8_t(Access::Member));
  // A stranger now finds no room, and is closed at once. All four stay.
  Dial e(rig, thief);
  rig.step();
  CHECK(e.closed() && a.open() && b.open() && c.open() && d.open());
}

static void third_stranger_evicts_oldest_stranger() {
  // Never the roster phone, and never a free slot: strangers hold two at most.
  const SlotView two[4] = {{true, Peer::Other, 3000}, {true, Peer::Roster, 89000}, {true, Peer::Other, 9000}, {false, Peer::Other, 0}};
  CHECK(pickSlot(two) == 2);
  const SlotView one[4] = {{true, Peer::Roster, 1}, {false, Peer::Other, 0}, {true, Peer::Other, 7}, {true, Peer::Roster, 2}};
  CHECK(pickSlot(one) == 1);
  const SlotView last[4] = {{true, Peer::Roster, 1}, {true, Peer::Other, 7}, {true, Peer::Roster, 9}, {true, Peer::Roster, 2}};
  CHECK(pickSlot(last) == 1);
  const SlotView none[4] = {};
  CHECK(pickSlot(none) == 0);
  PortRig rig;
  Pair first, second, third;
  Dial owner(rig, rig.owner), a(rig, first);
  for (int i = 0; i < 3; ++i) rig.step();
  TestClock::now += 1000;
  Dial b(rig, second);
  rig.step();
  rig.step();
  CHECK(owner.greeted() && a.greeted() && b.greeted() && a.phone.status == uint8_t(Access::Unknown));
  TestClock::now += 1000;
  Dial c(rig, third);
  rig.step();
  rig.step();
  CHECK(a.closed() && c.greeted() && b.open() && owner.open());
}

static void stranger_idle_16s_closed() {
  PortRig rig;
  Pair stranger;
  Dial d(rig, stranger);
  rig.step();
  rig.step();
  CHECK(d.greeted() && d.phone.status == uint8_t(Access::Unknown));
  TestClock::now += 14999;
  rig.step();
  CHECK(d.open());
  TestClock::now += 1001;
  rig.step();
  CHECK(d.closed());
}

static void roster_idle_89s_kept() {
  PortRig rig;
  Dial d(rig, rig.owner);
  rig.step();
  rig.step();
  CHECK(d.greeted() && d.phone.status == uint8_t(Access::Owner));
  TestClock::now += 89000;
  rig.step();
  CHECK(d.open());
  TestClock::now += 1000;
  rig.step();
  CHECK(d.closed());
}

// A refused, damaged or interrupted update goes on with the same lights.
struct Section {
  int start, stop;
  bool freeze, active = true;
  std::vector<int> pixels, data;
  bool reset = false;
  bool isActive() const { return active; }
  void deallocateData() { data.clear(); }
  Section& markForReset() { reset = true; return *this; }
};
struct Strip {
  std::vector<Section> sections;
  bool busy = false;
  int frames = 0; // until the running frame ends
  void waitForIt() { if (frames && !--frames) busy = false; }
  bool isServicing() const { return busy; }
  size_t getSegmentsNum() const { return sections.size(); }
  Section& getSegment(size_t i) { return sections[i]; }
};
void pauseTests() {
  Strip strip;
  strip.sections = {{0, 10, false, true, std::vector<int>(10, 5), std::vector<int>(900)},
                    {10, 26, true, true, std::vector<int>(16, 9), std::vector<int>(40)},
                    {0, 0, false, false, {}, {}}};
  strip.busy = true;
  CHECK(!pauseEffects(strip)); // still drawing
  CHECK(strip.sections[0].data.size() == 900 && !strip.sections[0].reset);
  strip.frames = 1;
  CHECK(pauseEffects(strip));
  const auto& effect = strip.sections[0];
  const auto& held = strip.sections[1];
  CHECK(strip.sections.size() == 3 && effect.start == 0 && effect.stop == 10 && held.start == 10 && held.stop == 26);
  CHECK(effect.data.empty() && effect.reset);
  CHECK(held.freeze && !held.reset && held.pixels == std::vector<int>(16, 9) && held.data.size() == 40);
  CHECK(!strip.sections[2].reset);
}

int main() {
  pauseTests();
  remoteTests();
  invite_at_eleven_promotes_and_confirms();
  armAndRecoveryTests();
  invited_away_refused();
  accept_on_setup_ap_is_closed();
  same_phone_replaces_its_older_session();
  waiting_takes_no_lock();
  four_roster_sessions_refuse_stranger();
  third_stranger_evicts_oldest_stranger();
  stranger_idle_16s_closed();
  roster_idle_89s_kept();
  Rig rig;
  Pair primary, wife, guest, thief;
  CHECK(rig.roster.begin(true, 0));

  // The label's key and the home network are not enough.
  {
    Link l(rig, thief);
    CHECK(l.alive && l.phone.status == uint8_t(Access::Unknown));
    for (const char* path : {"/json/state", "/json/info", "/json/cfg", "/presets.json"}) CHECK(l.ask("GET", path) == 403);
    CHECK(l.ask("POST", "/json/state", "{\"on\":true}") == 403);
    CHECK(l.ask("MCO", "phones") == 403 && l.ask("MCO", "claim", "Thief") == 403 && l.ask("MCO", "release") == 403);
    CHECK(rig.wled.asked.empty());
  }
  // Claim: ask, switch the power off and on, claim.
  {
    Link l(rig, primary);
    CHECK(l.ask("MCO", "arm") == 200);
    const int saves = rig.flash.saves;
    CHECK(l.ask("MCO", "arm") == 429 && rig.flash.saves == saves);
    CHECK(rig.roster.begin(true, 0));
    CHECK(l.ask("MCO", "claim", "Owner") == 200);
    CHECK(l.ask("GET", "/json/info") == 200 && l.body == "{}");
  }
  // An owner at home reaches WLED, byte for byte.
  {
    Link l(rig, primary);
    CHECK(l.phone.status == uint8_t(Access::Owner));
    const std::string big(5000, 'x');
    CHECK(l.ask("POST", "/upload", big, "multipart/form-data; boundary=abc") == 200);
    const auto& sent = rig.wled.asked.back();
    CHECK(sent.find("POST /upload HTTP/1.1\r\n") == 0 && sent.find("Content-Type: multipart/form-data; boundary=abc\r\n") != std::string::npos);
    CHECK(sent.substr(sent.find("\r\n\r\n") + 4) == big);
    rig.wled.answer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nyou\r\n0\r\n\r\n";
    CHECK(l.ask("GET", "/json/eff") == 200 && l.body == "helloyou");
    const std::string large(9000, 'y');
    rig.wled.answer = "HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n" + large;
    CHECK(l.ask("GET", "/presets.json") == 200 && l.body == large);
    // WLED stops half way: the phone must see a broken reply, not a short one.
    rig.wled.answer = "HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\nabc";
    CHECK(l.ask("GET", "/presets.json") == 0 && !l.alive);
    rig.wled.answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
  }
  {
    Link l(rig, primary);
    rig.wled.down = true;
    CHECK(l.ask("GET", "/json/info") == int(failedStatus) && l.alive);
    CHECK(l.ask("POST", "/json/state", std::string(3000, 'z')) == int(failedStatus) && l.alive);
    rig.wled.down = false;
    // Firmware never goes through WLED, however it is spelled.
    const size_t asked = rig.wled.asked.size();
    for (const char* path : {"/update", "/UPDATE", "/update?x", "/updatebootloader", "/%75pdate", "/x%2f", "/a\\b", "update"})
      CHECK(l.ask("GET", path) == int(refusedStatus));
    CHECK(l.ask("POST", "/update", "image") == int(refusedStatus) && l.ask("PUT", "/json/state") == int(refusedStatus));
    CHECK(rig.wled.asked.size() == asked && l.alive);
  }
  // An invitation works once, for its own phone.
  uint8_t code[32], other[32];
  C::random(code, 32); C::random(other, 32);
  const auto invite = [&](const uint8_t* secret, bool owner, const std::string& name) {
    return std::string(1, owner) + std::string((const char*)secret, 32) + name;
  };
  {
    Link owner(rig, primary);
    CHECK(!Link(rig, guest, code).alive);
    CHECK(owner.ask("MCO", "invite", invite(code, false, "Guest")) == 200);
    {
      // The wrong secret cannot even read the box's answer.
      Wire w; Session s; Phone_ p(thief);
      w.in = p.hello(rig.id.pub, rig.mac, other);
      CHECK(rig.box.greet(s, w, rig.id.secret, rig.id.pub, rig.mac, rig.now) && !p.finish(w.out));
      CHECK(rig.roster.count() == 1);
    }
    Link early(rig, thief, code); // holds this invitation and waits
    CHECK(early.alive);
    CHECK(owner.ask("MCO", "invite", invite(other, true, "Wife")) == 200);
    CHECK(early.ask("GET", "/json/info") == 0 && !early.alive && rig.roster.count() == 1);
    Link l(rig, wife, other);
    CHECK(l.phone.status == uint8_t(Access::Invited) && l.ask("GET", "/json/info") == 200);
    CHECK(rig.roster.count() == 2 && rig.roster.find(wife.pub)->owner);
    CHECK(!Link(rig, thief, other).alive);
    CHECK(owner.ask("MCO", "invite", invite(code, false, "Guest")) == 200);
    rig.now.uptime += Invitation::life;
    CHECK(!Link(rig, guest, code).alive);
    CHECK(owner.ask("MCO", "invite", invite(code, false, "Guest")) == 200);
    CHECK(Link(rig, guest, code).ask("MCO", "phones") == 200);
    for (const auto& bad : {std::string("x"), invite(code, false, ""), invite(code, false, "a\"b"), std::string(1, 2) + std::string(32, 'a') + "N"})
      CHECK(owner.ask("MCO", "invite", bad) == 400);
  }
  // A guest changes light, nothing else.
  {
    Link l(rig, guest);
    CHECK(l.phone.status == uint8_t(Access::Member));
    CHECK(l.ask("POST", "/json/state", "{\"on\":true,\"seg\":[{\"id\":0,\"bri\":9}]}") == 200);
    CHECK(rig.wled.asked.back().find("{\"on\":true,\"seg\":[{\"id\":0,\"bri\":9}]}") != std::string::npos);
    CHECK(l.ask("POST", "/json/state", "{\"rb\":true}") == int(refusedStatus));
    CHECK(l.ask("POST", "/json/cfg", "{\"nw\":{}}") == int(refusedStatus));
    CHECK(l.ask("POST", "/upload", "x") == int(refusedStatus) && l.ask("GET", "/settings/wifi") == int(refusedStatus));
    CHECK(l.ask("MCO", "invite", invite(code, true, "Me")) == 403 && l.ask("MCO", "remove", key(primary)) == 403);
    CHECK(l.ask("MCO", "apps", std::string(1, 1)) == 403 && !rig.policy.on && l.ask("MCO", "release") == 403);
    CHECK(l.ask("MCO", "phones") == 200 && l.body.find("\"name\":\"Owner\",\"owner\":true") != std::string::npos);
    // Private text stays masked for guests.
    const std::string cfg = "{\"nw\":{\"ins\":[{\"ssid\":\"SecretNet\"}]}}";
    rig.wled.answer = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(cfg.size()) + "\r\n\r\n" + cfg;
    CHECK(l.ask("GET", "/json/cfg") == 200 && l.body.find("Secret") == std::string::npos && l.body.size() == cfg.size());
    rig.wled.answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    // Removed while connected: the very next request is refused.
    Link owner(rig, wife);
    CHECK(owner.ask("MCO", "remove", key(guest)) == 200);
    CHECK(l.ask("GET", "/json/state") == 403);
    CHECK(owner.ask("MCO", "apps", std::string(1, 1)) == 200 && rig.policy.on);
    // Control away from home needs the label once, and an owner at home.
    const std::string signature(86, 'A');
    CHECK(owner.ask("MCO", "cloud", std::string(1, 1)) == 400 && !rig.policy.online);
    CHECK(owner.ask("MCO", "cloud", std::string(1, 1) + signature.substr(1) + "!") == 400 && owner.ask("MCO", "cloud", std::string(1, 2)) == 400);
    CHECK(owner.ask("MCO", "cloud", std::string(1, 1) + signature) == 200 && rig.policy.online && rig.policy.label == signature);
    CHECK(owner.ask("MCO", "cloud", std::string(1, 0)) == 200 && !rig.policy.online && owner.ask("MCO", "cloud", std::string(1, 1)) == 200);
    CHECK(owner.ask("MCO", "cloud") == 200 && owner.body.find("\"host\":\"cloud.example\",\"port\":443,\"on\":true,\"state\":2") != std::string::npos);
    rig.policy.usable = false;
    CHECK(owner.ask("MCO", "cloud") == 500);
    rig.policy.usable = true;
    CHECK(owner.ask("MCO", "apps", std::string(1, 2)) == 400 && owner.ask("MCO", "nonsense") == 403);
    CHECK(owner.ask("MCO", "phones", std::string(releaseHeader + 1, 'x')) == 400);
  }
  // Away from home an owner has the limits of decision 0024.
  {
    rig.now.away = true;
    Link l(rig, primary);
    CHECK(l.ask("GET", "/settings/wifi") == int(refusedStatus) && l.ask("POST", "/upload", "x") == int(refusedStatus));
    CHECK(l.ask("GET", "/json/state") == 200 && l.ask("MCO", "arm") == 403 && l.ask("MCO", "release") == 403);
    CHECK(l.ask("MCO", "claim", "Owner") == 403);
    rig.now.away = false;
  }
  // Firmware: only ours, only for this board, never older, only an owner.
  {
    std::string image(5000, 0);
    CHECK(C::random((uint8_t*)&image[0], image.size()));
    const std::string good = rig.main.release(image);
    CHECK(good.size() == releaseHeader);
    Link l(rig, primary);
    for (size_t i = 0; i < good.size(); ++i) {
      std::string bad = good;
      bad[i] ^= 1;
      const int code = l.ask("MCO", "release-check", bad);
      CHECK(code == 406 || code == 400);
    }
    CHECK(l.ask("MCO", "release-check", rig.other.release(image)) == 406);
    CHECK(l.ask("MCO", "release-check", rig.main.release(image, "esp32dev_8M", 5, 1)) == 406);
    CHECK(l.ask("MCO", "release-check", rig.main.release(image, "esp32dev_16M")) == 412);
    CHECK(l.ask("MCO", "release-check", rig.main.release(image, "esp32dev_8M", 4)) == 426);
    CHECK(l.ask("MCO", "release-check", rig.main.release(std::string(100001, 'x'))) == 413);
    CHECK(l.ask("MCO", "release-check", good.substr(0, releaseHeader - 1)) == 400);
    // The first test format named no server. It stays refused, whoever signed it.
    CHECK(good.substr(0, 8) == "MCOBOX" + std::to_string(releaseFormat) + "\n");
    CHECK(l.ask("MCO", "release-check", good.substr(0, 6) + "1\n" + good.substr(8, 172)) == 400);
    CHECK(l.ask("MCO", "release-check", good.substr(0, 6) + "1\n" + good.substr(8, releaseHeader - 8)) == 400);
    // Registered: the whole address counts, and older releases are no way out.
    const bool before = rig.policy.online;
    for (const char* server : {"relay.example.test:8443", "other.example.test:443", "relay.example.test"}) {
      const std::string moved = rig.main.release(image, "esp32dev_8M", 5, 0, server);
      rig.policy.online = true;
      CHECK(l.ask("MCO", "release-check", moved) == 421);
      CHECK(l.ask("MCO", "release-check", good) == 200);
      rig.policy.online = false; // nothing to lose yet
      CHECK(l.ask("MCO", "release-check", moved) == 200);
      CHECK(l.ask("MCO", "release-check", moved.substr(0, 116) + good.substr(116, 32) + moved.substr(148)) == 406);
    }
    rig.policy.online = before;
    CHECK(rig.slot.image.empty() && rig.slot.next.empty());
    // Nothing arrives without an approval, and one approval is one upload.
    CHECK(l.ask("MCO", "update", image) == 0 && !l.alive && rig.slot.image.empty());
    Link m(rig, primary);
    CHECK(m.ask("MCO", "release-check", good) == 200 && m.ask("MCO", "update", image) == 200);
    CHECK(rig.slot.next == image);
    CHECK(m.ask("MCO", "update", image) == 0 && !m.alive);
    rig.slot.next.clear();
    // The signed file, then another image of the same size.
    Link n(rig, primary);
    std::string swapped = image;
    swapped[4999] ^= 1;
    CHECK(n.ask("MCO", "release-check", good) == 200 && n.ask("MCO", "update", swapped) == 500);
    CHECK(rig.slot.next.empty() && rig.slot.aborts > 0 && !rig.slot.open);
    // Someone else, another size, too late, or a cut connection.
    Link w(rig, wife);
    CHECK(n.ask("MCO", "release-check", good) == 200);
    CHECK(w.ask("MCO", "update", image) == 0 && !w.alive);
    CHECK(n.ask("MCO", "release-check", good) == 200 && n.ask("MCO", "update", image + "x") == 0);
    Link o(rig, primary);
    CHECK(o.ask("MCO", "release-check", good) == 200);
    rig.now.uptime += 120000;
    CHECK(o.ask("MCO", "update", image) == 0);
    Link p(rig, primary);
    CHECK(p.ask("MCO", "release-check", good) == 200);
    const std::string all = p.phone.ask("MCO", "update", image);
    CHECK(p.raw(all.substr(0, all.size() / 2)) == 0 && !p.alive && !rig.slot.open && rig.slot.next.empty());
    // Storage fails half way.
    Link q(rig, primary);
    rig.slot.full = true;
    CHECK(q.ask("MCO", "release-check", good) == 200 && q.ask("MCO", "update", image) == 500 && rig.slot.next.empty());
    rig.slot.full = false;
    // The spare key works too.
    CHECK(q.ask("MCO", "release-check", rig.spare.release(image, "esp32dev_8M", 9, 1)) == 200);
    CHECK(q.ask("MCO", "update", image) == 200 && rig.slot.next == image);
    rig.now.away = true;
    CHECK(q.ask("MCO", "release-check", good) == 403 && q.ask("MCO", "update", image) == 403);
    rig.now.away = false;
    Link stranger(rig, thief);
    CHECK(stranger.ask("MCO", "release-check", good) == 403 && stranger.ask("MCO", "update", image) == 403);
  }
  // Another box's ID, a changed byte anywhere, a replay, a cut or garbage.
  CHECK(!Link(rig, primary, nullptr, "aabbccdd0012").alive);
  {
    Phone_ p(primary);
    const std::string hello = p.hello(rig.id.pub, rig.mac);
    for (size_t i = 0; i < hello.size(); ++i) {
      Wire w; Session s;
      w.in = hello; w.in[i] ^= 0x80;
      CHECK(!rig.box.greet(s, w, rig.id.secret, rig.id.pub, rig.mac, rig.now) && w.out.empty());
    }
    for (size_t i = 0; i < hello.size(); i += 3) {
      Wire w; Session s;
      w.in = hello.substr(0, i);
      CHECK(!rig.box.greet(s, w, rig.id.secret, rig.id.pub, rig.mac, rig.now) && w.out.empty());
    }
  }
  const size_t before = rig.wled.asked.size();
  for (int bit = 0; bit < 60; ++bit) {
    Link l(rig, primary);
    std::string m = l.phone.ask("POST", "/json/state", "{\"on\":false}");
    const size_t head = 2 + 1 + std::string("POST /json/state 12").size() + 16;
    if (size_t(bit) < head) { m[size_t(bit)] ^= 1; CHECK(l.raw(m) == 0 && !l.alive); }
  }
  CHECK(rig.wled.asked.size() == before);
  {
    Link l(rig, primary);
    const std::string once = l.phone.ask("GET", "/json/state");
    CHECK(l.raw(once) == 200);
    CHECK(l.raw(once) == 0 && !l.alive);
    // Replaying a whole recorded connection fails: the box's key is new.
    Phone_ p(primary);
    Wire w; Session s;
    w.in = p.hello(rig.id.pub, rig.mac);
    const std::string hello = w.in;
    CHECK(rig.box.greet(s, w, rig.id.secret, rig.id.pub, rig.mac, rig.now) && p.finish(w.out));
    const std::string order = p.ask("POST", "/json/state", "{\"on\":true}");
    Wire w2; Session s2;
    w2.in = hello + order;
    const size_t asked = rig.wled.asked.size();
    CHECK(rig.box.greet(s2, w2, rig.id.secret, rig.id.pub, rig.mac, rig.now));
    CHECK(!rig.box.serve(s2, w2, rig.wled, *rig.b, rig.now) && rig.wled.asked.size() == asked);
  }
  {
    // Length games with the body.
    for (const auto& [line, last] : std::vector<std::pair<std::string, bool>>{{"GET /json/state 5", true}, {"POST /json/state 0", false},
         {"POST /json/state 99999999", false}, {"POST /json/state", true}, {"POST /json/state -1", false}, {"", true}, {"POST /json/state 05", false}}) {
      Link l(rig, primary);
      CHECK(l.raw(l.phone.record(line, last)) == 0 && !l.alive);
    }
    Link l(rig, primary);
    CHECK(l.raw(l.phone.record("POST /json/state 4", false) + l.phone.record("{\"on\":true}", true)) == 0 && !l.alive);
    Link m(rig, primary);
    CHECK(m.raw(m.phone.record("POST /json/state 40", false) + m.phone.record("{\"on\":true}", true)) == 0 && !m.alive);
  }
  // Release: the box forgets everyone, and is not up for grabs by itself.
  {
    Link l(rig, wife);
    CHECK(l.ask("MCO", "release") == 200 && rig.roster.count() == 0 && !rig.policy.on && !rig.policy.online);
    CHECK(l.ask("GET", "/json/state") == 403);
  }
  std::cout << "secure ok\n";
}
