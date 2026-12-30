#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""The frame patches in this tree's wled00/, checked in place and on a host.

The structural checks read wled00/ and find every hook where the frame
patches put it. The staged checks build each mco/test/*_test.cpp marked
"// mco-test: staged" against a copy of the wled00/ sources it needs, in a
temporary directory with a mocked wled.h and a timer_layout.h cut from
fcn_declare.h, and run it. Nothing is written into the tree.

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


class FramePatches(unittest.TestCase):
    def assertContains(self, filename, text):
        self.assertTrue(text in read(filename), f"{filename} lacks {text!r}")

    def test_clock_hooks(self):
        ntp = read("ntp.cpp")
        for hook in ("mco_frame::recordResponse()", "#define NTP_SYNC_INTERVAL 600UL"):
            self.assertEqual(ntp.count(hook), 1, hook)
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
