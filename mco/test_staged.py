#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""The frame patches in this tree's wled00/, checked in place and on a host.

The structural checks read wled00/ and find every hook where the frame
patches put it. Those of stall recovery also compare its files with upstream
WLED at the commit in mco/BASE, through git: without git or that commit (a
shallow clone) they fail, never skip. The staged checks build each
mco/test/*_test.cpp marked "// mco-test: staged" against a copy of the
wled00/ sources it needs, in a temporary directory with a mocked wled.h and
a timer_layout.h cut from fcn_declare.h, and run it. Nothing is written into
the tree.

Run by mco/test.sh, or by hand from anywhere: python3 -B mco/test_staged.py
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WLED = ROOT / "wled00"
TESTS = ROOT / "mco" / "test"
JSON = WLED / "src" / "dependencies" / "json"


def read(filename):
    return (WLED / filename).read_text()


def marker(path):
    """The "// mco-test:" marker among the first 10 lines, as mco/test.sh reads it."""
    with path.open() as source:
        for _, line in zip(range(10), source):
            found = re.match(r"// mco-test: *(.*)", line.rstrip("\n"))
            if found:
                return found.group(1)
    return None


def upstream(filename):
    """wled00/<filename> at the upstream commit in mco/BASE. Never skipped."""
    base = (ROOT / "mco" / "BASE").read_text().split()[0]
    try:
        shown = subprocess.run(["git", "-C", str(ROOT), "show", f"{base}:wled00/{filename}"],
                               capture_output=True, text=True)
    except OSError as error:
        raise AssertionError(f"git is needed to read upstream {filename}: {error}") from None
    if shown.returncode:
        raise AssertionError(f"cannot read upstream {filename} at {base} (a shallow clone?):\n"
                             f"{shown.stderr}")
    return shown.stdout


# Stall recovery is opt-in. Every hook sits in a block of its own, and a
# replaced line keeps its original in the #else branch.
STALL = "#if defined(ESP32) && defined(MCO_STALL_RECOVERY)"
STALL_INCLUDE = re.compile(re.escape(STALL) +
                           r'\n(?:#define MCO_STALL_IMPLEMENTATION\n)?#include "mco_stall\.h"\n#endif\n')
STALL_HOOK = re.compile(re.escape(STALL) + r"\n(?:  [^\n]*\n)+(?:#else\n([^\n]*\n))?#endif\n")
# The files stall recovery hooks: their hook blocks (beside the include) and
# the reboot requests (doReboot = ...) upstream has in them, every one of
# which now goes through mco_stall::setReboot.
RECOVERY = {
    "button.cpp": (2, 1), "cfg.cpp": (5, 2), "file.cpp": (3, 0), "json.cpp": (3, 1),
    "ota_update.cpp": (4, 2), "presets.cpp": (1, 0), "set.cpp": (4, 3), "util.cpp": (1, 0),
    "wled.cpp": (5, 1), "wled_server.cpp": (5, 3),
}


def missing_from(original, edited):
    """The first line of original that edited does not keep, in order, or None."""
    lines = iter(edited.splitlines(keepends=True))
    for number, line in enumerate(original.splitlines(keepends=True), 1):
        if line not in lines:
            return f"line {number}: {line!r}"
    return None


# How each staged test is built: the include flag for the staged directory
# and the wled00/ files copied into it. "timer_layout.h" is cut from
# fcn_declare.h; "wled.h" is the mock.
STAGED = {
    # The real playlist.cpp with its playback hook, against virtual flash and
    # time. As a system header, so only the test's own warnings fail it.
    "staged_test.cpp": ("-isystem", ["playlist.cpp", "mco_frame_plan.h", "mco_frame_clock.h",
                                     "mco_frame_play.h", "wled.h"]),
    "dates_test.cpp": ("-I", ["mco_dates.h", "timer_layout.h"]),
    "resume_test.cpp": ("-I", ["mco_resume.h", "timer_layout.h"]),
}


def stage(directory, files):
    for filename in files:
        if filename == "wled.h":
            (directory / filename).write_text("// Mocked by staged_test.cpp\n")
        elif filename == "timer_layout.h":
            # Use the patched Timer layout from this exact tree.
            declarations = read("fcn_declare.h")
            start = declarations.index("struct Timer {")
            (directory / filename).write_text(
                declarations[start:declarations.index("void addTimer(", start)])
        else:
            shutil.copyfile(WLED / filename, directory / filename)


def build_and_run(test, source, include, files):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp) / "wled00"
        directory.mkdir()
        stage(directory, files)
        executable = Path(tmp) / "check"
        build = subprocess.run([
            os.environ.get("CXX", "c++"), "-std=c++11", "-Wall", "-Wextra",
            "-Werror", "-isystem", str(JSON), include, str(directory),
            str(source), "-o", str(executable),
        ], capture_output=True, text=True)
        test.assertEqual(build.returncode, 0, f"{source.name} does not build:\n{build.stderr}")
        result = subprocess.run([str(executable)], capture_output=True, text=True)
        test.assertEqual(result.returncode, 0,
                         f"{source.name} failed:\n{result.stdout}{result.stderr}")


def between(test, filename, first, hook, last):
    """hook appears once in filename, after first and before last."""
    source = read(filename)
    test.assertEqual(source.count(hook), 1, f"{filename}: {hook}")
    test.assertLess(source.index(first), source.index(hook), f"{filename}: {hook} before {first}")
    test.assertLess(source.index(hook), source.index(last), f"{filename}: {hook} after {last}")


class StateHooks(unittest.TestCase):
    """mco_hooks.h: every state change from the network is asked about first."""

    def test_weak_defaults_admit(self):
        hooks = read("mco_hooks.cpp")
        for default in ("__attribute__((weak)) bool mcoAdmitState(const uint8_t*, size_t, uint32_t) "
                        "{ return true; }",
                        "__attribute__((weak)) bool mcoAdmitApi() { return true; }"):
            self.assertEqual(hooks.count(default), 1, default)
        self.assertEqual(read("mco_hooks.h").count("constexpr uint32_t mcoUnknownSender = 0;"), 1)

    def test_http_and_websocket(self):
        # The /json POST handler, after its lock and before its parse
        # (upstream wled_server.cpp:425-431), and refused with 403.
        between(self, "wled_server.cpp", "requestJSONBufferLock(JSON_LOCK_SERVER)",
                "!mcoAdmitState(static_cast<const uint8_t*>(request->_tempObject), request->contentLength(),\n"
                "                       uint32_t(request->client()->remoteIP()))) {\n"
                "      releaseJSONBufferLock();\n"
                "      serveJsonError(request, 403, ERR_DENIED);\n",
                "deserializeJson(*pDoc, (uint8_t*)(request->_tempObject))")
        # A /ws text frame (upstream ws.cpp:48-53), refused with ERR_DENIED
        # as the other refusals on that socket answer (upstream ws.cpp:49).
        between(self, "ws.cpp", "requestJSONBufferLock(JSON_LOCK_WS_RECEIVE)",
                "if (!mcoAdmitState(data, len, uint32_t(client->remoteIP()))) {\n"
                "          releaseJSONBufferLock();\n"
                "          client->text(F(\"{\\\"error\\\":1}\")); // ERR_DENIED\n"
                "          return;\n",
                "deserializeJson(*pDoc, data, len)")

    def test_udp_and_mqtt(self):
        # The API over UDP (upstream udp.cpp:648-660): the HTTP API runs only
        # when admitted, and JSON is parsed only when admitted, with no sender.
        udp = read("udp.cpp")
        self.assertEqual(udp.count("handleSet("), 1)
        self.assertEqual(udp.count("deserializeJson("), 1)
        between(self, "udp.cpp", "  udpIn[packetSize] = '\\0';",
                "    if (udpIn[0] >= 'A' && udpIn[0] <= 'Z' && mcoAdmitApi()) { //HTTP API\n",
                "      handleSet(nullptr, apireq);")
        between(self, "udp.cpp", "      handleSet(nullptr, apireq);",
                "    } else if (udpIn[0] == '{' && mcoAdmitState(udpIn, packetSize, mcoUnknownSender)) {"
                " //JSON API\n      DeserializationError error = deserializeJson(*pDoc, udpIn);\n",
                "UsermodManager::onUdpPacket(udpIn, packetSize);")
        # MQTT's /api topic (upstream mqtt.cpp:115-124), the same way.
        mqtt = read("mqtt.cpp")
        self.assertEqual(mqtt.count("handleSet("), 1)
        self.assertEqual(mqtt.count("deserializeJson("), 1)
        between(self, "mqtt.cpp", 'PSTR("/api")',
                "        if (mcoAdmitState(reinterpret_cast<const uint8_t*>(payloadStr), total, mcoUnknownSender)) {\n"
                "          deserializeJson(*pDoc, payloadStr);\n",
                "      } else if (mcoAdmitApi()) { //HTTP API\n")
        between(self, "mqtt.cpp", "deserializeJson(*pDoc, payloadStr);",
                "      } else if (mcoAdmitApi()) { //HTTP API\n"
                "        String apireq = \"win\"; apireq += '&'; // reduce flash string usage\n"
                "        apireq += payloadStr;\n        handleSet(nullptr, apireq);\n",
                "releaseJSONBufferLock();\n    }\n  } else if (strlen(topic) != 0) {")

    def test_every_hooked_file_includes_the_header(self):
        hooked = sorted(path.name for path in WLED.glob("*.cpp")
                        if "mcoAdmitState(" in path.read_text() or "mcoAdmitApi(" in path.read_text())
        self.assertEqual(hooked, ["mco_hooks.cpp", "mqtt.cpp", "udp.cpp", "wled_server.cpp", "ws.cpp"])
        for filename in hooked:
            self.assertEqual(read(filename).count('#include "mco_hooks.h"'), 1, filename)


class FramePatches(unittest.TestCase):
    def assertContains(self, filename, text):
        self.assertTrue(text in read(filename), f"{filename} lacks {text!r}")

    def test_clock_hooks(self):
        ntp = read("ntp.cpp")
        # The stock define stays (upstream ntp.cpp:25); the frame clock only
        # shortens the interval, through one helper used at both sites
        # (upstream ntp.cpp:201,241).
        for hook in ("mco_frame::recordResponse()",
                     "#define NTP_SYNC_INTERVAL 42000UL //Get fresh NTP time about twice per day",
                     "mco_frame::ntpInterval(mco_dates::any(timers), NTP_SYNC_INTERVAL)"):
            self.assertEqual(ntp.count(hook), 1, hook)
        self.assertEqual(ntp.count("1000*ntpSyncSeconds()"), 2)
        # The stock interval must stay above the 300 s a failed lookup
        # subtracts from it (upstream ntp.cpp:241), as the fast one does.
        self.assertEqual(ntp.count("static_assert(NTP_SYNC_INTERVAL > 300, "), 1)
        self.assertLess(ntp.index("#define NTP_SYNC_INTERVAL"), ntp.index("static_assert(NTP_SYNC_INTERVAL"))
        self.assertEqual(ntp.count("NTP_SYNC_INTERVAL"), 3)
        # Only a real NTP response stamps the clock, never a DNS retry.
        self.assertContains("ntp.cpp",
                            "  toki.setTime(departed, TOKI_TS_NTP);\n  mco_frame::recordResponse();\n")

    def test_frame_hooks(self):
        for filename, hook in (("cfg.cpp", "mco_frame::configure(doc)"),
                               ("json.cpp", "mco_frame::writeInfo(root)"),
                               ("wled_server.cpp", "mco_frame::requestRefresh(root)"),
                               ("wled_server.cpp", "mco_frame::requestHold(root)"),
                               ("playlist.cpp", "mco_frame::play(presetCycledTime)")):
            self.assertEqual(read(filename).count(hook), 1, f"{filename}: {hook}")

    def test_dates_hooks(self):
        self.assertContains("cfg.cpp", "mco_dates::read(timer, ::timers.back())")
        self.assertContains("ntp.cpp", "dates.tick(timers")

    def test_resume_hooks(self):
        ntp = read("ntp.cpp")
        # Observe the untouched startup state before any timer can run, and
        # let a timer due this minute replace the recovered action.
        self.assertLess(ntp.index("mco_resume::startup().observe("),
                        ntp.index("mco_resume::startup().decide("))
        self.assertLess(ntp.index("mco_resume::startup().decide("),
                        ntp.rindex("    checkTimers();"))
        self.assertContains("presets.cpp", "mco_resume::wakePart(fdo")

    def test_recovery_hooks(self):
        hooked = sorted(path.name for path in WLED.glob("*.cpp")
                        if "MCO_STALL_RECOVERY" in path.read_text())
        self.assertEqual(hooked, sorted(RECOVERY))
        for filename, (blocks, reboots) in RECOVERY.items():
            with self.subTest(filename):
                source = read(filename)
                self.assertEqual(source.count('#include "mco_stall.h"'), 1)
                self.assertEqual(source.count("mco_stall::setReboot("), reboots)
                stripped, includes = STALL_INCLUDE.subn("", source)
                self.assertEqual(includes, 1)
                kept = []
                stripped, hooks = STALL_HOOK.subn(
                    lambda block: kept.append(block.group(1)) or block.group(1) or "", stripped)
                self.assertEqual(hooks, blocks)
                self.assertFalse("mco_stall" in stripped or "MCO_STALL_RECOVERY" in stripped,
                                 "stall recovery code outside an opt-in block")
                # Every reboot request is replaced, its original kept in #else.
                self.assertEqual(sum("doReboot = " in line for line in kept if line), reboots)
                self.assertEqual(source.count("doReboot = "), reboots)
                # Stripping the opt-in blocks must yield every upstream
                # statement, including the exact OTA condition and all
                # existing reboot requests. Other features only insert.
                original = upstream(filename)
                self.assertEqual(original.count("doReboot = "), reboots)
                self.assertIsNone(missing_from(original, stripped))
        wled = read("wled.cpp")
        self.assertEqual(wled.count("mco_stall::monitor.beat();"), 1)
        self.assertLess(wled.index("lastRun = millis();"), wled.index("mco_stall::monitor.beat();"))
        self.assertEqual(read("ota_update.cpp").count("mco_stall::Guard mcoGuard;"), 2)
        self.assertEqual(read("file.cpp").count("mco_stall::FileGuard mcoGuard;"), 2)
        self.assertContains("wled_server.cpp", "mco_stall::protectUpload(request);")
        self.assertContains("json.cpp", "mco_stall::writeInfo(root);")

    def test_rollback_hooks(self):
        wled = read("wled.cpp")
        self.assertEqual(wled.count("mco_rollback::begin();"), 1)
        self.assertEqual(wled.count("mco_rollback::beat(millis());"), 1)
        self.assertLess(wled.index("mco_rollback::begin();"), wled.index("handleBootLoop();"))
        self.assertLess(wled.index("mco_rollback::beat(millis());"),
                        wled.index("mco_stall::monitor.beat();"))
        self.assertContains("json.cpp", "mco_rollback::writeInfo(root);")
        # A trial build keeps upstream's boot-loop recovery, except its
        # second, unverified automatic slot switch.
        native = read("util.cpp").split("case BOOTLOOP_ACTION_OTA:", 1)[1]
        before, after = native.split("#ifndef MCO_PRIOR_DIGEST", 1)
        guarded, rest = after.split("#endif", 1)
        self.assertTrue("Update.rollBack();" in guarded)
        self.assertFalse("Update.rollBack();" in before + rest)
        self.assertTrue("++bl_actiontracker;" in rest)

    def test_staged_programs(self):
        marked = sorted(path.name for path in TESTS.glob("*_test.cpp")
                        if marker(path) == "staged")
        self.assertEqual(marked, sorted(STAGED),
                         "every file marked // mco-test: staged needs an entry in STAGED, and only those")
        for name in marked:
            include, files = STAGED[name]
            with self.subTest(name):
                build_and_run(self, TESTS / name, include, files)


if __name__ == "__main__":
    unittest.main()
