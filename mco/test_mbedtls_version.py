# SPDX-License-Identifier: EUPL-1.2
"""mco/mbedtls.version names the mbedTLS the device toolchain ships.

CI builds that tag and runs the box's crypto against it (job `mbedtls`). When
PlatformIO's ESP32 framework libraries are installed (after a `pio run` of a
secure env), every chip's mbedtls/build_info.h must name the same version as
the file. Without PlatformIO, as on the host job, the check is skipped, unless
MCO_REQUIRE_PIO_MBEDTLS=1 says the libraries must be there: then it fails, as
the `firmware` job runs it after a pioarduino build. A libraries folder whose
headers the check cannot find fails either way, because then the toolchain
has moved its files and the check would otherwise go quiet.
"""
import glob
import os
import re
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VERSION_FILE = os.path.join(HERE, "mbedtls.version")
# The package of the ESP32 framework's prebuilt libraries, one folder per chip.
LIBS = "framework-arduinoespressif32-libs"


def platformio_core_dir():
    return os.environ.get("PLATFORMIO_CORE_DIR") or os.path.join(os.path.expanduser("~"), ".platformio")


def required_by(environ):
    return environ.get("MCO_REQUIRE_PIO_MBEDTLS") == "1"


def device_headers(core_dir):
    pattern = os.path.join(core_dir, "packages", LIBS, "*", "include", "mbedtls", "mbedtls", "include",
                           "mbedtls", "build_info.h")
    return sorted(glob.glob(pattern))


def header_version(path):
    with open(path, encoding="utf-8") as f:
        m = re.search(r'^#define MBEDTLS_VERSION_STRING\s+"([^"]+)"', f.read(), re.M)
    if not m:
        raise AssertionError(f"no MBEDTLS_VERSION_STRING in {path}")
    return m.group(1)


def check_device_toolchain(tag, core_dir, required):
    """None when every chip's header names `tag`. A reason to skip when the
    libraries are not installed and nothing requires them. AssertionError in
    every other case."""
    headers = device_headers(core_dir)
    if not headers:
        libs = os.path.join(core_dir, "packages", LIBS)
        if os.path.exists(libs):
            raise AssertionError(f"{libs} exists but holds no */include/mbedtls/mbedtls/include/mbedtls/"
                                 "build_info.h: the toolchain moved its headers, so update this check")
        if required:
            raise AssertionError(f"MCO_REQUIRE_PIO_MBEDTLS=1 but {libs} is not installed: "
                                 "build a pioarduino env first")
        return ("PlatformIO's ESP32 framework libraries are not installed; "
                "run `python3 -B mco/build.py build --env mco_octa_v4_secure ...` first")
    for header in headers:
        if "v" + header_version(header) != tag:
            raise AssertionError(f"{header} names v{header_version(header)}, mco/mbedtls.version {tag}")
    return None


class MbedtlsVersion(unittest.TestCase):
    def test_file_is_one_tag(self):
        with open(VERSION_FILE, encoding="utf-8") as f:
            text = f.read()
        self.assertRegex(text, r"\Av\d+\.\d+\.\d+\n\Z")

    def test_file_names_the_device_toolchain_version(self):
        with open(VERSION_FILE, encoding="utf-8") as f:
            tag = f.read().strip()
        skip = check_device_toolchain(tag, platformio_core_dir(), required_by(os.environ))
        if skip:
            self.skipTest(skip)


class DeviceToolchainCheck(unittest.TestCase):
    """check_device_toolchain on fake PlatformIO trees."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.core = self.tmp.name

    def libs(self):
        return os.path.join(self.core, "packages", LIBS)

    def chip(self, name, version):
        folder = os.path.join(self.libs(), name, "include", "mbedtls", "mbedtls", "include", "mbedtls")
        os.makedirs(folder)
        with open(os.path.join(folder, "build_info.h"), "w", encoding="utf-8") as f:
            f.write(f'#pragma once\n#define MBEDTLS_VERSION_STRING         "{version}"\n')

    def test_nothing_installed_skips_unless_required(self):
        self.assertIsInstance(check_device_toolchain("v3.6.5", self.core, required=False), str)
        with self.assertRaisesRegex(AssertionError, "MCO_REQUIRE_PIO_MBEDTLS"):
            check_device_toolchain("v3.6.5", self.core, required=True)

    def test_libraries_without_headers_fail_required_or_not(self):
        os.makedirs(os.path.join(self.libs(), "esp32", "include", "mbedtls"))
        for required in (False, True):
            with self.assertRaisesRegex(AssertionError, "build_info.h"):
                check_device_toolchain("v3.6.5", self.core, required=required)

    def test_every_chip_must_name_the_tag(self):
        self.chip("esp32", "3.6.5")
        self.chip("esp32s3", "3.6.5")
        for required in (False, True):
            self.assertIsNone(check_device_toolchain("v3.6.5", self.core, required=required))
        self.chip("esp32c3", "3.6.4")
        with self.assertRaisesRegex(AssertionError, "esp32c3"):
            check_device_toolchain("v3.6.5", self.core, required=False)

    def test_a_header_without_a_version_fails(self):
        self.chip("esp32", "3.6.5")
        folder = os.path.join(self.libs(), "esp32s3", "include", "mbedtls", "mbedtls", "include", "mbedtls")
        os.makedirs(folder)
        with open(os.path.join(folder, "build_info.h"), "w", encoding="utf-8") as f:
            f.write("#pragma once\n")
        with self.assertRaisesRegex(AssertionError, "MBEDTLS_VERSION_STRING"):
            check_device_toolchain("v3.6.5", self.core, required=False)

    def test_the_variable_requires_it(self):
        for value, expected in (("1", True), ("", False), ("0", False), (None, False)):
            env = {} if value is None else {"MCO_REQUIRE_PIO_MBEDTLS": value}
            self.assertEqual(required_by(env), expected, value)


if __name__ == "__main__":
    unittest.main()
