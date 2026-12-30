// SPDX-License-Identifier: EUPL-1.2
// mco-test: -lcrypto
// mco-test-args: noise-vectors
// mco-test-mbedtls: -lmbedcrypto
// The box's side of the encrypted channel against published vectors.
// Usage: noise_test VECTORS, where VECTORS holds "name value" lines.
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>
#ifdef MCO_TEST_MBEDTLS
#include "NoiseCrypto.h"
using Crypto = mco_power::MbedCrypto;
#else
#include "openssl_crypto.h"
using Crypto = OpenSslCrypto;
#endif

using namespace mco_power;
using Bytes = std::vector<uint8_t>;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

static Bytes hex(const std::string& s) {
  Bytes b;
  for (size_t i = 0; i + 1 < s.size(); i += 2) b.push_back(uint8_t(std::stoul(s.substr(i, 2), nullptr, 16)));
  return b;
}
struct Vector {
  std::map<std::string, Bytes> v;
  std::vector<std::pair<Bytes, Bytes>> messages;
  bool psk = false;
};

static void check(Vector& t) {
  auto& v = t.v;
  uint8_t pub[32];
  CHECK(Crypto::base(pub, v["resp_static"].data()));
  CHECK(sameBytes(pub, v["init_remote_static"].data(), 32));
  const auto& pro = v["init_prologue"];
  const Bytes& m1 = t.messages[0].second;

  Responder<Crypto> r;
  Bytes out(m1.size());
  CHECK(r.hear(v["resp_static"].data(), pub, t.psk, pro.data(), pro.size(), m1.data(), m1.size(), out.data()));
  CHECK(Bytes(out.begin(), out.begin() + m1.size() - Responder<Crypto>::helloOverhead) == t.messages[0].first);
  uint8_t phone[32];
  CHECK(Crypto::base(phone, v["init_static"].data()) && sameBytes(phone, r.phone(), 32));

  Cipher<Crypto> receive, send;
  const auto& reply = t.messages[1];
  Bytes answer(reply.first.size() + Responder<Crypto>::replyOverhead);
  CHECK(!r.answer(t.psk ? nullptr : pub, reply.first.data(), reply.first.size(), answer.data(), receive, send));
  CHECK(r.answer(t.psk ? v["init_psks"].data() : nullptr, reply.first.data(), reply.first.size(), answer.data(),
                 receive, send, v["resp_ephemeral"].data()));
  CHECK(answer == reply.second);
  if (!v["handshake_hash"].empty()) CHECK(Bytes(r.binding(), r.binding() + 32) == v["handshake_hash"]);
  CHECK(!r.answer(nullptr, nullptr, 0, answer.data(), receive, send));

  for (size_t i = 2; i < t.messages.size(); ++i) {
    const auto& m = t.messages[i];
    Bytes text(m.second.size());
    if (i % 2) {
      CHECK(send.seal(nullptr, 0, m.first.data(), m.first.size(), text.data()) && text == m.second);
    } else {
      // A changed byte is refused and does not use up the message.
      for (size_t at = 0; at < m.second.size(); at += 5) {
        Bytes bad = m.second;
        bad[at] ^= 1;
        CHECK(!receive.open(nullptr, 0, bad.data(), bad.size(), text.data()));
      }
      CHECK(receive.open(nullptr, 0, m.second.data(), m.second.size(), text.data()));
      text.resize(m.first.size());
      CHECK(text == m.first);
      Bytes again(m.second.size());
      CHECK(!receive.openAt(receive.next() - 1, nullptr, 0, m.second.data(), m.second.size(), again.data()));
    }
  }

  // Any change to the first message, or another prologue, ends it.
  for (size_t at = 0; at < m1.size(); ++at) {
    // The top bit of a public key does not count (RFC 7748, section 5), but
    // the transcript still covers it.
    Bytes bad = m1;
    bad[at] ^= 0x80;
    CHECK(!r.hear(v["resp_static"].data(), pub, t.psk, pro.data(), pro.size(), bad.data(), bad.size(), out.data()));
  }
  const uint8_t other[] = "other";
  CHECK(!r.hear(v["resp_static"].data(), pub, t.psk, other, 5, m1.data(), m1.size(), out.data()));
  CHECK(!r.hear(v["resp_static"].data(), pub, !t.psk, pro.data(), pro.size(), m1.data(), m1.size(), out.data()));
  for (size_t size = 0; size < Responder<Crypto>::helloOverhead; ++size)
    CHECK(!r.hear(v["resp_static"].data(), pub, t.psk, pro.data(), pro.size(), m1.data(), size, out.data()));
  // A public key of small order would make the shared secret predictable.
  for (uint8_t weak : {0, 1}) {
    Bytes bad = m1;
    std::fill(bad.begin(), bad.begin() + 32, 0);
    bad[0] = weak;
    CHECK(!r.hear(v["resp_static"].data(), pub, t.psk, pro.data(), pro.size(), bad.data(), bad.size(), out.data()));
  }
}

int main(int argc, char** argv) {
  CHECK(argc == 2);
  std::ifstream in(argv[1]);
  std::string name, value;
  std::vector<Vector> all;
  while (in >> name >> value) {
    if (value == "-") value.clear();
    if (name == "protocol") { all.emplace_back(); all.back().psk = value.find("psk2") != std::string::npos; }
    else if (name == "payload") all.back().messages.emplace_back(hex(value), Bytes());
    else if (name == "ciphertext") all.back().messages.back().second = hex(value);
    else all.back().v[name] = hex(value);
  }
  CHECK(all.size() == 3);
  for (auto& v : all) check(v);

  // Gaps are fine, going back is not, and a used-up key stops.
  Cipher<Crypto> a, b;
  const uint8_t key[32] = {7};
  uint8_t sealed[17], text[17];
  CHECK(!a.seal(nullptr, 0, key, 1, sealed));
  a.set(key); b.set(key);
  Bytes third;
  for (int i = 0; i < 3; ++i) CHECK(a.seal(nullptr, 0, key, 1, sealed));
  CHECK(!b.openAt(3, nullptr, 0, sealed, 17, text) && b.next() == 0);
  CHECK(b.openAt(2, nullptr, 0, sealed, 17, text) && text[0] == 7 && b.next() == 3);
  CHECK(!b.openAt(2, nullptr, 0, sealed, 17, text));
  CHECK(!b.openAt(Cipher<Crypto>::limit, nullptr, 0, sealed, 17, text));
  std::cout << "noise ok\n";
}
