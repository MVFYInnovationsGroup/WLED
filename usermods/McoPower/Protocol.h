// SPDX-License-Identifier: EUPL-1.2
#pragma once

#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <time.h>

namespace mco_power {

// PIOArduino 55.03.39 sets MBEDTLS_SSL_KEEP_PEER_CERTIFICATE, but not
// MBEDTLS_HAVE_TIME_DATE. Also require the issuer, intermediates and leaf
// to be valid against the board's NTP clock before sending credentials.
class Validity {
  uint64_t from = 0, until = UINT64_MAX;
  static uint64_t utc(int year, int month, int day, int hour, int minute, int second) {
    return year * 10000000000ULL + month * 100000000 + day * 1000000 +
           hour * 10000 + minute * 100 + second;
  }
  template<class Date>
  static uint64_t utc(const Date& d) {
    return utc(d.year, d.mon, d.day, d.hour, d.min, d.sec);
  }
public:
  template<class Certificate>
  bool intersect(const Certificate* cert) {
    if (!cert) return false;
    for (; cert; cert = cert->next) {
      auto a = utc(cert->valid_from), b = utc(cert->valid_to);
      if (a > from) from = a;
      if (b < until) until = b;
    }
    return from != 0 && until >= from;
  }
  bool includes(time_t epoch) const {
    struct tm now;
    if (!from || !gmtime_r(&epoch, &now)) return false;
    auto value = utc(now.tm_year + 1900, now.tm_mon + 1, now.tm_mday,
                     now.tm_hour, now.tm_min, now.tm_sec);
    return value >= from && value <= until;
  }
};

enum class Action { Check, On, Off, View, Level, Look, End, Cancel, Start, Clock, OnAt, OffAt };
// The longest canonical KLOOK including its section token takes 151 bytes.
constexpr size_t maxCommand = 160;
struct Zone {
  uint8_t id = 0;
  uint16_t start = 0, length = 0;
  bool present() const { return length != 0; }
  uint32_t stop() const { return uint32_t(start) + length; }
  bool same(const Zone& b) const {
    return id == b.id && start == b.start && length == b.length;
  }
  bool overlaps(uint32_t first, uint32_t end) const {
    return first < end && start < end && first < stop();
  }
};
struct Options {
  uint32_t colors[3]{}; // RRGGBBWW
  uint16_t temperature = 256; // leave unchanged
  uint16_t minutes = 0;
  uint8_t level = 0, motion = 0, speed = 0, intensity = 0;
};
enum class Result { Busy, On, Off };

struct Command {
  char id[33];
  Action action;
  uint64_t until;  // absolute UTC milliseconds
  char proof[33]{};
  Options options{};
  Zone zone{};
  bool keep = false;
  uint64_t at = 0;
  bool lighting() const { return action >= Action::View && action <= Action::Start; }
  bool timed() const { return action == Action::OnAt || action == Action::OffAt; }
};

inline int digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

inline bool identifier(const char* s, char (&to)[33]) {
  if (strlen(s) != 32) return false;
  for (unsigned i = 0; i < 32; ++i) if (digit(s[i]) < 0) return false;
  memcpy(to, s, sizeof(to));
  return true;
}

template<class T>
inline bool decimal(const char* s, int lo, int hi, T& value) {
  if (!*s || (*s == '0' && s[1])) return false;
  int v = 0;
  for (; *s; ++s) {
    if (*s < '0' || *s > '9') return false;
    v = v * 10 + (*s - '0');
    if (v > hi) return false;
  }
  if (v < lo) return false;
  value = T(v);
  return true;
}

inline bool parseZone(char* token, Zone& zone) {
  char* first = strchr(token + 1, ':');
  if (!first) return false;
  *first++ = 0;
  char* length = strchr(first, ':');
  if (!length) return false;
  *length++ = 0;
  return decimal(token + 1, 0, 255, zone.id) &&
      decimal(first, 0, 65534, zone.start) && decimal(length, 1, 65535, zone.length) &&
      zone.stop() <= 65535;
}

inline bool epochMillis(const char* time, uint64_t& value) {
  if (strlen(time) != 13 || time[0] == '0') return false;
  value = 0;
  for (unsigned i = 0; i < 13; ++i) {
    if (time[i] < '0' || time[i] > '9') return false;
    value = value * 10 + (time[i] - '0');
  }
  return true;
}

inline bool parse(const char* text, size_t size, Command& out) {
  if (size < 49 || size > maxCommand || memchr(text, 0, size)) return false;
  char buffer[maxCommand + 1];
  memcpy(buffer, text, size);
  buffer[size] = 0;
  char* fields[12] = {buffer};
  unsigned count = 1;
  for (size_t i = 0; i < size; ++i) {
    if (buffer[i] != ' ') continue;
    if (count >= 12 || !i || !buffer[i-1] || i+1 >= size) return false;
    buffer[i] = 0;
    fields[count++] = buffer+i+1;
  }
  out = Command{};
  if (count < 3 || !identifier(fields[0], out.id)) return false;
  if (*fields[1] == 'Z') {
    if (count < 4 || !parseZone(fields[1], out.zone)) return false;
    --count;
    for (unsigned i = 1; i < count; ++i) fields[i] = fields[i+1];
  }
  if (!epochMillis(fields[count-1], out.until)) return false;
  const char* op = fields[1];
  if (count == 3) {
    if (!strcmp(op, "VIEW")) out.action = Action::View;
    else if (out.zone.present()) return false;
    else if (!strcmp(op, "CHECK")) out.action = Action::Check;
    else if (!strcmp(op, "CLOCK")) out.action = Action::Clock;
    else if (!strcmp(op, "ON")) out.action = Action::On;
    else if (!strcmp(op, "OFF")) out.action = Action::Off;
    else return false;
    return true;
  }
  if (!identifier(fields[count-2], out.proof)) return false;
  if (count == 5 && !out.zone.present() && (!strcmp(op, "ONAT") || !strcmp(op, "OFFAT"))) {
    out.action = !strcmp(op, "ONAT") ? Action::OnAt : Action::OffAt;
    return epochMillis(fields[2], out.at) && out.at < out.until;
  }
  Options& opt = out.options;
  if (count == 4 && !strcmp(op, "CANCEL")) { out.action = Action::Cancel; return true; }
  if (count == 4 && out.zone.present() && !strcmp(op, "START")) { out.action = Action::Start; return true; }
  if (count < 5 || !decimal(fields[2], 0, 1440, opt.minutes)) return false;
  if (*op == 'K') {
    if (!opt.minutes) return false;
    ++op;
    out.keep = true;
  }
  if (count == 5 && !strcmp(op, "END") && (opt.minutes || out.zone.present())) {
    out.action = Action::End; return true;
  }
  if (count < 6 || !decimal(fields[3], 1, 255, opt.level)) return false;
  if (count == 6 && !strcmp(op, "LEVEL")) { out.action = Action::Level; return true; }
  if (count != 11 || strcmp(op, "LOOK") || strlen(fields[4]) != 24) return false;
  out.action = Action::Look;
  for (unsigned i = 0; i < 24; ++i) {
    const int nibble = digit(fields[4][i]);
    if (nibble < 0) return false;
    opt.colors[i/8] = (opt.colors[i/8] << 4) | unsigned(nibble);
  }
  return opt.colors[0] && decimal(fields[5], 0, 256, opt.temperature) &&
         decimal(fields[6], 0, 11, opt.motion) && decimal(fields[7], 0, 255, opt.speed) &&
         decimal(fields[8], 0, 255, opt.intensity);
}

// One outstanding operation per board. Server deadlines increase with each
// new operation. Never execute an old operation after a local state change.
class Gate {
  uint64_t lastExpiry = 0;
  char lastId[33] = {};

public:
  bool fresh(const Command& c, uint64_t now) const {
    return c.until > lastExpiry && c.until > now && c.until - now <= 6000 &&
        strcmp(c.id, lastId);
  }
  bool accept(const Command& c, uint64_t now) {
    if (!fresh(c, now)) return false;
    lastExpiry = c.until;
    memcpy(lastId, c.id, sizeof(lastId));
    return true;
  }
  template<class Read, class Write>
  Result apply(const Command& c, uint64_t now, bool safe, Read read, Write write) {
    if (c.action > Action::Off || !accept(c, now) || !safe) return Result::Busy;
    const bool desired = c.action == Action::On;
    if (c.action != Action::Check && desired != read()) write(desired);
    return read() ? Result::On : Result::Off;
  }
};

// One in-flight rendezvous, never a persistent alarm. Hold no JSON or
// strip lock while waiting. Only release an ordinary master command once
// both uptime and UTC agree, the approved state still matches and the
// strip is safe. The normal power path rechecks the gate and clears timers.
class TimedPower {
  char proof[33]{};
  uint64_t sampled = 0, start = 0;
  uint32_t started = 0;
  bool expected = false;
  Command pending{};

public:
  bool waiting() const { return pending.at != 0; }
  bool needsPoll(uint64_t now, uint32_t uptime, bool on) const {
    return waiting() && (!now || now >= pending.at || on != expected || uptime - started >= 3700);
  }
  void forget() { sampled = 0; }
  bool review(Gate& gate, const Command& c, uint64_t now, bool safe, bool on) {
    forget();
    if (waiting() || c.action != Action::Clock || !safe || !gate.accept(c, now)) return false;
    expected = on;
    sampled = now;
    memcpy(proof, c.id, sizeof(proof));
    return true;
  }
  bool arm(const Gate& gate, const Command& c, uint64_t now, uint32_t uptime, bool safe, bool on) {
    const auto review = sampled;
    forget();
    if (!review || now < review || now - review >= 30000 || !safe || waiting() ||
        !c.timed() || !gate.fresh(c, now) || c.at < now + 100 || c.at > now + 3500 ||
        c.at >= c.until || strcmp(c.proof, proof) || expected != on ||
        on == (c.action == Action::OnAt)) return false;
    start = now;
    started = uptime;
    pending = c;
    return true;
  }
  enum class Step { Waiting, Refused, Due };
  Step poll(uint64_t now, uint32_t uptime, bool safe, bool on, Command& out) {
    const uint32_t elapsed = uptime - started;
    const bool valid = waiting() && safe && on == expected && elapsed < 3700 &&
        now >= start && now < pending.until && now <= pending.at + 100 &&
        now <= start + elapsed + 100 && now + 100 >= start + elapsed;
    if (valid && now < pending.at) return Step::Waiting;
    out = pending;
    pending = Command{};
    if (!valid) return Step::Refused;
    out.action = out.action == Action::OnAt ? Action::On : Action::Off;
    return Step::Due;
  }
};

// Accept one bounded, uncompressed response from the provisioned origin.
// There are no redirects, chunked responses or pipelined requests.
class Response {
  char bytes[1024 + maxCommand + 1];
  size_t used = 0;
  size_t start = 0;
  size_t length = 0;

  bool headers() {
    if (start > 1024 || start < 19 || strncmp(bytes, "HTTP/1.1 200 ", 13)) return false;
    for (size_t i = 0; i < start; ++i) {
      if (bytes[i] == '\r' && i + 1 < start && bytes[i + 1] == '\n') { ++i; continue; }
      if (bytes[i] < ' ' && bytes[i] != '\t') return false;
    }
    char* line = strstr(bytes, "\r\n") + 2;
    while (line < bytes + start - 2) {
      char* end = strstr(line, "\r\n");
      *end = '\0';
      char* colon = strchr(line, ':');
      if (!colon || colon == line) return false;
      *colon = '\0';
      if (strpbrk(line, " \t")) return false;
      if (!strcasecmp(line, "Transfer-Encoding") || !strcasecmp(line, "Content-Encoding")) return false;
      if (!strcasecmp(line, "Content-Length")) {
        if (length) return false;
        char* p = colon + 1;
        while (*p == ' ' || *p == '\t') ++p;
        for (; *p; ++p) {
          if (*p < '0' || *p > '9') return false;
          length = 10 * length + (*p - '0');
          if (length > maxCommand) return false;
        }
        if (!length) return false;
      }
      line = end + 2;
    }
    return length != 0;
  }

public:
  bool feed(const char* data, size_t size) {
    if (size >= sizeof(bytes) - used || memchr(data, '\0', size)) return false;
    memcpy(bytes + used, data, size);
    used += size;
    bytes[used] = '\0';
    if (!start) {
      const char* separator = strstr(bytes, "\r\n\r\n");
      if (!separator) return used < 1024;
      start = separator - bytes + 4;
      if (!headers()) return false;
    }
    return used <= start + length;
  }

  bool complete() const { return start && used == start + length; }
  const char* body() const { return bytes + start; }
  size_t size() const { return length; }
};

}  // namespace mco_power
