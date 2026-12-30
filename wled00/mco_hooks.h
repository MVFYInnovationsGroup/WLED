// SPDX-License-Identifier: EUPL-1.2
#pragma once
// Questions WLED asks before it acts. Each has a weak default in
// mco_hooks.cpp that keeps stock WLED's behaviour; a usermod that builds a
// locked box overrides it with a strong definition of its own.
#include <stddef.h>
#include <stdint.h>

// A state change from the network, before WLED parses it: the body of a
// POST to /json or /json/<anything but cfg> (wled_server.cpp), a text frame
// on /ws (ws.cpp), or a JSON command over UDP (udp.cpp) or MQTT (mqtt.cpp).
// `remoteIp` is the sender's address as uint32_t(IPAddress) gives it
// (wled.cpp:807 at 54ad04bd), so loopback is uint32_t(IPAddress(127, 0, 0, 1)).
// False refuses the change: WLED answers 403 over HTTP, {"error":1}
// (ERR_DENIED) on /ws, and drops it everywhere else. The default admits
// everything.
bool mcoAdmitState(const uint8_t* data, size_t len, uint32_t remoteIp);

// The sender UDP and MQTT pass: a datagram's source address can be forged,
// and a broker passes on anyone's message, so neither names one. Never
// loopback.
constexpr uint32_t mcoUnknownSender = 0;

// A command for WLED's HTTP API ("win&...", handleSet in set.cpp) over UDP
// or MQTT, before it runs. False drops it. The default admits it.
bool mcoAdmitApi();
