# SPDX-License-Identifier: EUPL-1.2
"""mco/mbedtls.version names the mbedTLS the device toolchain ships.

CI builds that tag and runs the box's crypto against it (job `mbedtls`). When
PlatformIO's ESP32 framework libraries are installed (after a `pio run` of a
secure env), every chip's mbedtls/build_info.h must name the same version as
the file. Without PlatformIO, as on the host job, the check is skipped.
"""
import glob
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VERSION_FILE = os.path.join(HERE, "mbedtls.version")


def platformio_core_dir():
    return os.environ.get("PLATFORMIO_CORE_DIR") or os.path.join(os.path.expanduser("~"), ".platformio")


def device_headers():
    pattern = os.path.join(
        platformio_core_dir(), "packages", "framework-arduinoespressif32-libs", "*",
        "include", "mbedtls", "mbedtls", "include", "mbedtls", "build_info.h")
    return sorted(glob.glob(pattern))


def header_version(path):
    with open(path, encoding="utf-8") as f:
        m = re.search(r'^#define MBEDTLS_VERSION_STRING\s+"([^"]+)"', f.read(), re.M)
    if not m:
        raise AssertionError(f"no MBEDTLS_VERSION_STRING in {path}")
    return m.group(1)


class MbedtlsVersion(unittest.TestCase):
    def test_file_is_one_tag(self):
        with open(VERSION_FILE, encoding="utf-8") as f:
            text = f.read()
        self.assertRegex(text, r"\Av\d+\.\d+\.\d+\n\Z")

    def test_file_names_the_device_toolchain_version(self):
        headers = device_headers()
        if not headers:
            self.skipTest("PlatformIO's ESP32 framework libraries are not installed; "
                          "run `python3 -B mco/build.py build --env mco_octa_v4_secure ...` first")
        with open(VERSION_FILE, encoding="utf-8") as f:
            tag = f.read().strip()
        for header in headers:
            self.assertEqual("v" + header_version(header), tag, header)


if __name__ == "__main__":
    unittest.main()
