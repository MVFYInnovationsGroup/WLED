// SPDX-License-Identifier: EUPL-1.2
#pragma once
// The app's own controller requests, carried by the relay (ADR 0024).
// Portable and allocation-free, so the host tests run this exact code.
// The controller decides what may happen away from home. Nothing here
// trusts the relay or the phone for that.
#include <stdio.h>
#include "Protocol.h"

namespace mco_power {

constexpr size_t maxTunnelBody = 16384;
constexpr size_t maxTunnelReply = 262144;
// Local answers for "not allowed away from home" and "could not ask WLED".
constexpr unsigned refusedStatus = 451, failedStatus = 502;

struct Tunnel {
  char id[33];
  char path[96];
  bool write;
  size_t length;
  uint64_t until;
  bool config() const { return write && !strcmp(path, "/json/cfg"); }
  // These replies carry network names, broker accounts or the access
  // point's hardware address. None of them may leave the home.
  bool masked() const {
    return !write && (!strcmp(path, "/json/cfg") || !strcmp(path, "/cfg.json") ||
        !strcmp(path, "/json/info") || !strcmp(path, "/json/si"));
  }
  // Only the status of the settings page matters: it reports a PIN lock.
  bool statusOnly() const { return !strcmp(path, "/settings/ui"); }
};

inline bool tunnelPath(const char* path, bool write) {
  if (write) return !strcmp(path, "/json/state") || !strcmp(path, "/json/cfg");
  for (const char* allowed : {"/json/info", "/json/state", "/json/si", "/json/cfg", "/json/eff",
                              "/json/pal", "/json/fxdata", "/json/live", "/presets.json",
                              "/cfg.json", "/settings/ui"})
    if (!strcmp(path, allowed)) return true;
  constexpr char pages[] = "/json/palx?page=";
  uint8_t page;
  return !strncmp(path, pages, sizeof(pages) - 1) && decimal(path + sizeof(pages) - 1, 0, 99, page);
}

inline bool parseTunnel(const char* text, size_t size, Tunnel& out) {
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
  out = Tunnel{};
  if (count != 5 || !identifier(fields[0], out.id) || strlen(fields[2]) >= sizeof(out.path) ||
      !epochMillis(fields[4], out.until)) return false;
  out.write = !strcmp(fields[1], "TPOST");
  if (!out.write && strcmp(fields[1], "TGET")) return false;
  strcpy(out.path, fields[2]);
  return tunnelPath(out.path, out.write) &&
      decimal(fields[3], out.write ? 2 : 0, out.write ? int(maxTunnelBody) : 0, out.length);
}

// Each command is used once, in order, and only while it is current.
class TunnelGate {
  uint64_t last = 0;
public:
  bool accept(const Tunnel& c, uint64_t now) { return accept(c.until, now); }
  bool accept(uint64_t until, uint64_t now) {
    if (!now || until <= last || until <= now || until - now > 12000) return false;
    last = until;
    return true;
  }
};

// Strict streaming JSON. ArduinoJson also accepts single quotes and
// unquoted or escaped names, so anything it could read differently from
// this scanner is refused. Arrays do not appear in a path.
class Json {
public:
  static constexpr unsigned maxDepth = 12;
  static constexpr unsigned maxPath = 160;
private:
  enum class Want : uint8_t { Value, FirstValue, FirstKey, Key, Colon, Next, Done };
  Want want = Want::Value;
  char kinds[maxDepth + 1] = {};
  uint8_t marks[maxDepth + 1] = {}; // path length outside each container
  char path_[maxPath + 1] = {};
  uint8_t used = 0;
  uint8_t depth_ = 0;
  bool text = false, name = false, escape = false, bare = false;

  bool open(char kind) {
    if (depth_ >= maxDepth) return false;
    kinds[++depth_] = kind;
    marks[depth_] = used;
    want = kind == '{' ? Want::FirstKey : Want::FirstValue;
    return true;
  }
  void valueEnded() { want = depth_ ? Want::Next : Want::Done; }
  bool close(char kind) {
    if (!depth_ || kinds[depth_] != kind) return false;
    used = marks[depth_--];
    path_[used] = 0;
    valueEnded();
    return true;
  }

public:
  enum class At : uint8_t { Space, Mark, Name, NameEnd, Text, Quote, Bare, Open, Close };
  const char* path() const { return path_; }
  unsigned depth() const { return depth_; }
  bool done() const { return want == Want::Done && !bare; }

  // Consumes one byte and says what it was. False means refuse the document.
  bool feed(char c, At& at) {
    if (text) {
      if (static_cast<unsigned char>(c) < 0x20) return false;
      if (name) {
        if (c == '\\') return false;
        if (c == '"') {
          text = name = false;
          want = Want::Colon;
          at = At::NameEnd;
          return true;
        }
        if (used >= maxPath) return false;
        path_[used++] = c;
        path_[used] = 0;
        at = At::Name;
        return true;
      }
      at = At::Text;
      if (escape) escape = false;
      else if (c == '\\') escape = true;
      else if (c == '"') { text = false; at = At::Quote; valueEnded(); }
      return true;
    }
    if (bare) {
      if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == 'E' || c == '+' ||
          c == '-' || c == '.') { at = At::Bare; return true; }
      bare = false;
      valueEnded();
    }
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { at = At::Space; return true; }
    at = At::Mark;
    switch (want) {
      case Want::FirstKey:
        if (c == '}') { at = At::Close; return close('{'); }
        [[fallthrough]];
      case Want::Key:
        if (c != '"') return false;
        used = marks[depth_];
        if (used) {
          if (used >= maxPath) return false;
          path_[used++] = '.';
        }
        path_[used] = 0;
        text = name = true;
        return true;
      case Want::Colon:
        if (c != ':') return false;
        want = Want::Value;
        return true;
      case Want::Next:
        if (c == ',') { want = kinds[depth_] == '{' ? Want::Key : Want::Value; return true; }
        if (c == '}' || c == ']') { at = At::Close; return close(c == '}' ? '{' : '['); }
        return false;
      case Want::FirstValue:
        if (c == ']') { at = At::Close; return close('['); }
        [[fallthrough]];
      case Want::Value:
        if (c == '{' || c == '[') { at = At::Open; return open(c); }
        if (c == '"') { text = true; at = At::Quote; return true; }
        if ((c >= '0' && c <= '9') || c == '-' || c == 't' || c == 'f' || c == 'n') {
          bare = true;
          at = At::Bare;
          return true;
        }
        return false;
      case Want::Done: return false;
    }
    return false;
  }
};

inline bool within(const char* path, const char* root) {
  const size_t n = strlen(root);
  return !strncmp(path, root, n) && (!path[n] || path[n] == '.');
}

// Who sent a state change. Relay: the app's own requests from away
// (TunnelRun). OtherApp: another device on the home network, while the
// owner lets other apps in (BoxRules.h, admitState).
enum class Allow : uint8_t { Relay, OtherApp };

// Commands that change light, never the controller. 54ad04bd
// json.cpp:383-560. Absent on purpose: rb (restart), win (every HTTP API
// command), wifi (starts the setup network), pin, rmcpal, ledmap, time.
// Other apps do not get psave and pdel either, which write and delete
// preset files (json.cpp:505-509).
class StateGuard {
  Json json;
  Allow allow_;
  bool allowed(const char* path) const {
    for (const char* key : {"on", "bri", "transition", "tt", "tb", "bs", "seg", "ps", "playlist",
                            "np", "nl", "mainseg", "n", "v", "o", "ib", "sb", "sc", "ql", "lor",
                            "live", "udpn.nn"})
      if (within(path, key)) return true;
    if (allow_ == Allow::Relay && (within(path, "psave") || within(path, "pdel"))) return true;
    return !strcmp(path, "udpn");
  }
  bool any = false;
public:
  explicit StateGuard(Allow allow) : allow_(allow) {}
  bool feed(const char* data, size_t size) {
    for (size_t i = 0; i < size; ++i) {
      Json::At at;
      if (!json.feed(data[i], at)) return false;
      if (!any && at != Json::At::Space) { if (data[i] != '{') return false; any = true; }
      if (at == Json::At::NameEnd && !allowed(json.path())) return false;
    }
    return true;
  }
  bool complete() const { return json.done(); }
};

// Schedules are the only settings that can change away from home. WLED
// resets these six when a partial document omits them (cfg.cpp:65-85,
// 186-193,385-396,568-574), so the app must repeat them. Each has to match
// what this controller reports right now, byte for byte.
class ConfigGuard {
  static constexpr const char* names[6] = {"nw.linked_remote", "hw.com", "hw.led.rgbwm",
      "hw.led.fps", "light.gc.bri", "light.gc.col"};
  static constexpr uint16_t sizes[6] = {192, 512, 8, 8, 16, 16};
  static constexpr uint16_t starts[6] = {0, 192, 704, 712, 720, 736};
  char kept[752];
  uint16_t lengths[6] = {}, seen[6] = {};
  Json json;
  bool learned = false, any = false, timers = false;
  int slot = -1;
  unsigned slotDepth = 0;

  static int slotFor(const char* path) {
    for (int i = 0; i < 6; ++i) if (!strcmp(path, names[i])) return i;
    return -1;
  }
  static bool parent(const char* path) {
    for (const char* p : {"nw", "hw", "hw.led", "light", "light.gc", "timers"})
      if (!strcmp(path, p)) return true;
    return false;
  }
  bool visit(char c, Json::At at) {
    if (at == Json::At::NameEnd && slot < 0) {
      slot = slotFor(json.path());
      slotDepth = json.depth();
      if (slot >= 0) return !seen[slot]; // a repeated field could hide a change
      if (learned && !within(json.path(), "timers.ins") && !parent(json.path())) return false;
      if (learned && !strcmp(json.path(), "timers.ins")) timers = true;
      return true;
    }
    if (slot < 0) {
      // A parent has to be an object. Its own value cannot be replaced.
      return !learned || !parent(json.path()) || at == Json::At::Space ||
          at == Json::At::Mark || at == Json::At::Close || at == Json::At::Name ||
          (at == Json::At::Open && c == '{');
    }
    // A separator at the outer level ends the value.
    if (at == Json::At::Space || (at == Json::At::Mark && c == ':' && json.depth() == slotDepth)) return true;
    if (json.depth() < slotDepth || (at == Json::At::Mark && json.depth() == slotDepth)) {
      const bool same = !learned || seen[slot] == lengths[slot];
      if (!learned) lengths[slot] = seen[slot];
      slot = -1;
      return same;
    }
    const uint16_t at_ = starts[slot] + seen[slot];
    if (learned ? seen[slot] >= lengths[slot] || kept[at_] != c : seen[slot] >= sizes[slot]) return false;
    if (!learned) kept[at_] = c;
    ++seen[slot];
    return true;
  }
  bool pass(const char* data, size_t size) {
    for (size_t i = 0; i < size; ++i) {
      Json::At at;
      if (!json.feed(data[i], at)) return false;
      if (!any && at != Json::At::Space) { if (data[i] != '{') return false; any = true; }
      if (!visit(data[i], at)) return false;
    }
    return true;
  }
public:
  bool learn(const char* data, size_t size) { return !learned && pass(data, size); }
  bool ready() {
    if (learned || !json.done()) return false;
    learned = true;
    any = false;
    json = Json{};
    memset(seen, 0, sizeof(seen));
    return true;
  }
  bool feed(const char* data, size_t size) { return learned && pass(data, size); }
  bool complete() const {
    if (!json.done() || !timers) return false;
    for (int i = 0; i < 6; ++i) if (seen[i] != lengths[i]) return false;
    return true;
  }
};

// Replaces private text with asterisks of the same length, so the app can
// still compare two readings and sizes stay exact.
class Mask {
  Json json;
  static bool hidden(const char* path) {
    for (const char* root : {"ap", "nw.ins", "if.mqtt", "if.hue", "wifi", "info.wifi"})
      if (within(path, root)) return true;
    return false;
  }
public:
  bool feed(char* data, size_t size) {
    for (size_t i = 0; i < size; ++i) {
      Json::At at;
      if (!json.feed(data[i], at)) return false;
      if (at == Json::At::Text && hidden(json.path())) data[i] = '*';
    }
    return true;
  }
  bool complete() const { return json.done(); }
};

// One HTTP response head. Body bytes received with it are kept in place.
class Head {
  char bytes[1025];
  size_t used = 0, start = 0;
public:
  unsigned status = 0;
  bool sized = false, chunked = false;
  size_t length = 0;

  bool complete() const { return start != 0; }
  const char* rest() const { return bytes + start; }
  size_t restSize() const { return used - start; }
  size_t room() const { return sizeof(bytes) - 1 - used; }
  char* space() { return bytes + used; }

  // Reads after data was placed in space(). Never call it once complete.
  bool advance(size_t size) {
    if (start || !size || size > room()) return false;
    // A zero byte is only possible in a body, after the blank line.
    used += size;
    bytes[used] = 0;
    char* end = strstr(bytes, "\r\n\r\n");
    if (!end) return room() != 0 && strlen(bytes) == used;
    start = end - bytes + 4;
    if (strncmp(bytes, "HTTP/1.", 7) || (bytes[7] != '0' && bytes[7] != '1') || bytes[8] != ' ') return false;
    for (int i = 9; i < 12; ++i) {
      if (bytes[i] < '0' || bytes[i] > '9') return false;
      status = status * 10 + unsigned(bytes[i] - '0');
    }
    if (status < 200) return false;
    end[2] = 0;
    for (char* line = strstr(bytes, "\r\n") + 2; *line;) {
      char* next = strstr(line, "\r\n");
      *next = 0;
      char* value = strchr(line, ':');
      if (!value) return false;
      *value++ = 0;
      while (*value == ' ' || *value == '\t') ++value;
      if (!strcasecmp(line, "Content-Encoding")) return false;
      if (!strcasecmp(line, "Transfer-Encoding")) {
        if (chunked || strcasecmp(value, "chunked")) return false;
        chunked = true;
      }
      if (!strcasecmp(line, "Content-Length")) {
        if (sized || !decimal(value, 0, int(maxTunnelReply), length)) return false;
        sized = true;
      }
      line = next + 2;
    }
    return !(sized && chunked);
  }
};

// Removes chunk framing in place. WLED streams its effect list this way.
class Chunks {
  enum class Part : uint8_t { Size, Extra, SizeEnd, Data, DataEnd, DataEnd2, Last, Done };
  Part part = Part::Size;
  uint32_t left = 0;
  uint8_t digits = 0, trailer = 0;
public:
  bool done() const { return part == Part::Done; }
  bool feed(char* data, size_t size, size_t& out) {
    out = 0;
    for (size_t i = 0; i < size; ++i) {
      const char c = data[i];
      switch (part) {
        case Part::Size: {
          const int d = c >= 'A' && c <= 'F' ? c - 'A' + 10 : digit(c);
          if (d >= 0) {
            if (++digits > 5) return false;
            left = left * 16 + unsigned(d);
          } else if (digits && c == '\r') part = Part::SizeEnd;
          else if (digits && c == ';') part = Part::Extra;
          else return false;
          break;
        }
        case Part::Extra: if (c == '\r') part = Part::SizeEnd; break;
        case Part::SizeEnd:
          if (c != '\n') return false;
          part = left ? Part::Data : Part::Last;
          break;
        case Part::Data: {
          const size_t n = left < size - i ? left : size - i;
          memmove(data + out, data + i, n);
          out += n;
          left -= uint32_t(n);
          i += n - 1;
          if (!left) part = Part::DataEnd;
          break;
        }
        case Part::DataEnd: if (c != '\r') return false; part = Part::DataEnd2; break;
        case Part::DataEnd2: if (c != '\n') return false; part = Part::Size; digits = 0; break;
        case Part::Last: // no trailers: exactly one blank line
          if (c != (trailer ? '\n' : '\r')) return false;
          if (trailer++) part = Part::Done;
          break;
        case Part::Done: return false;
      }
    }
    return true;
  }
};

// How the relay connection frames a reply.
template<class Out>
bool writeChunk(Out& out, const char* data, size_t size) {
  char frame[12];
  const int n = snprintf(frame, sizeof(frame), "%x\r\n", unsigned(size));
  return out.write(frame, size_t(n)) && out.write(data, size) && out.write("\r\n", 2);
}
template<class Out>
bool writeLastChunk(Out& out) { return out.write("0\r\n\r\n", 5); }

// Work space for one request. Held by the network worker, never on its stack.
struct TunnelBuffers {
  ConfigGuard config;
  Head head;
  char data[1024];
};

// Upstream and Local are open byte streams:
//   int read(char*, size_t)   > 0 bytes, 0 closed, < 0 failed
//   bool write(const char*, size_t)
// Local also has bool open() and close(). Upstream has
//   bool fetchBody(const Tunnel&)           request the body
//   bool startReply(const Tunnel&, status)  begin the reply
//   bool piece(const char*, size_t)         part of its body, never empty
//   bool finish()                           the reply is complete
// Returns false when the relay connection can no longer be trusted.
template<class Upstream, class Local>
class TunnelRun {
  const Tunnel& c;
  Upstream& up;
  Local& local;
  TunnelBuffers& b;

  bool readHead(Local& from) {
    b.head = Head{};
    while (!b.head.complete()) {
      const int n = from.read(b.head.space(), b.head.room());
      if (n <= 0 || !b.head.advance(size_t(n))) return false;
    }
    return true;
  }

  bool ask(bool write, const char* path, size_t length) {
    char line[200];
    int n;
    if (write) n = snprintf(line, sizeof(line), "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
        "Content-Type: application/json\r\nContent-Length: %u\r\n\r\n", path, unsigned(length));
    else n = snprintf(line, sizeof(line), "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", path);
    return n > 0 && size_t(n) < sizeof(line) && local.open() && local.write(line, size_t(n));
  }

  // Passes each decoded piece of a local body to use(data, size).
  template<class Use>
  bool localBody(Use use) {
    Chunks chunks;
    size_t total = 0;
    auto piece = [&](char* data, size_t size) {
      if (b.head.chunked && !chunks.feed(data, size, size)) return false;
      total += size;
      if (total > maxTunnelReply || (b.head.sized && total > b.head.length)) return false;
      return !size || use(data, size);
    };
    auto finished = [&] { return b.head.chunked ? chunks.done() : b.head.sized && total == b.head.length; };
    size_t held = b.head.restSize();
    if (held) {
      memcpy(b.data, b.head.rest(), held < sizeof(b.data) ? held : sizeof(b.data));
      if (!piece(b.data, held)) return false;
    }
    while (!finished()) {
      const int n = local.read(b.data, sizeof(b.data));
      if (n < 0) return false;
      if (!n) return !b.head.sized && !b.head.chunked;
      if (!piece(b.data, size_t(n))) return false;
    }
    return true;
  }

  bool chunk(const char* data, size_t size) { return up.piece(data, size); }
  bool begin(unsigned status) { return up.startReply(c, status); }
  bool end() { return up.finish(); }
  bool only(unsigned status) { local.close(); return begin(status) && end(); }

  template<class Guard>
  bool forward(Guard& guard, bool& accepted) {
    accepted = false;
    if (!up.fetchBody(c)) return false;
    b.head = Head{};
    while (!b.head.complete()) {
      const int n = up.read(b.head.space(), b.head.room());
      if (n <= 0 || !b.head.advance(size_t(n))) return false;
    }
    if (b.head.status != 200 || !b.head.sized || b.head.length != c.length ||
        b.head.restSize() > c.length) return false;
    size_t left = c.length;
    bool good = true, connected = ask(true, c.path, c.length);
    auto pass = [&](const char* data, size_t size) {
      left -= size;
      if (good && !guard.feed(data, size)) { good = false; local.close(); }
      // WLED acts on a complete body only. The last piece leaves here
      // only once the whole document has been accepted.
      if (good && !left && !guard.complete()) { good = false; local.close(); }
      if (good && connected && !local.write(data, size)) connected = false;
    };
    if (b.head.restSize()) pass(b.head.rest(), b.head.restSize());
    while (left) {
      const int n = up.read(b.data, left < sizeof(b.data) ? left : sizeof(b.data));
      if (n <= 0) { local.close(); return false; }
      pass(b.data, size_t(n));
    }
    refused = !good;
    accepted = good && connected;
    return true;
  }
  bool refused = false;

public:
  TunnelRun(const Tunnel& command, Upstream& upstream, Local& board, TunnelBuffers& buffers)
      : c(command), up(upstream), local(board), b(buffers) {}

  bool run() {
    bool ok = false;
    if (c.config()) {
      b.config = ConfigGuard{};
      if (!ask(false, "/json/cfg", 0) || !readHead(local) || b.head.status != 200 ||
          !localBody([&](const char* d, size_t n) { return b.config.learn(d, n); }) ||
          !b.config.ready()) return only(failedStatus);
      local.close();
    }
    if (c.write) {
      StateGuard state(Allow::Relay);
      if (!(c.config() ? forward(b.config, ok) : forward(state, ok))) { local.close(); return false; }
      if (!ok) return only(refused ? refusedStatus : failedStatus);
    } else if (!ask(false, c.path, 0)) return only(failedStatus);
    if (!readHead(local)) return only(failedStatus);
    if (c.statusOnly() || b.head.status != 200) return only(b.head.status);
    if (!begin(200)) return false;
    Mask mask;
    const bool masked = c.masked();
    // Once the reply has begun, a failure can only be shown by dropping it.
    ok = localBody([&](char* data, size_t size) {
      return (!masked || mask.feed(data, size)) && chunk(data, size);
    }) && (!masked || mask.complete());
    local.close();
    return ok && end();
  }
};

template<class Upstream, class Local>
bool serveTunnel(const Tunnel& command, Upstream& up, Local& local, TunnelBuffers& buffers) {
  return TunnelRun<Upstream, Local>(command, up, local, buffers).run();
}

}  // namespace mco_power
