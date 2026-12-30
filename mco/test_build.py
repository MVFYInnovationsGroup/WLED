# SPDX-License-Identifier: EUPL-1.2
"""Tests of mco/build.py. No device, key, credential or network is used.

The images and partition tables here are built in memory; the only processes
started are build.py itself (argument checks that stop before any build), git
on temporary repositories and, when present, openssl for the CI key helper.
"""
import configparser
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
import io
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build  # noqa: E402
from build import (FLAVOURS, INI, MCO_POWER, OCTA, PIN, PROFILES, RELAY_ROOTS, ROOT,  # noqa: E402
                   SECURE_MARK, UPDATE_VERSION,
                   build_inputs, build_options, canonical_origin, check_controller, check_tree,
                   pio_environment, env_name, envs, for_update, parse_env, read_envs,
                   shared_settings, source_of, update_keys, update_version, verify_build_dir,
                   verify_image, with_rollback, write_private_header)

# The token's name, joined here so the tree's own hygiene grep does not match this file.
TOKEN = b"MCO_DEVICE" + b"_TOKEN"

BUILD = ROOT / "mco/build.py"
KEYS = ROOT / "mco/ci-throwaway-keys.sh"

# What the other repository's cross-check compares for the Octa (its
# scripts/mco_for_wled_check.py, DEFINES and OPTIONS). It reads an env's own
# lines and resolves no `extends`, so every Octa env declares all of them.
ELECTRICAL_DEFINES = ("DATA_PINS", "LED_TYPES", "PIXEL_COUNTS", "MAX_LEDS",
                      "WLED_ETH_DEFAULT", "WLED_USE_ETHERNET")
ELECTRICAL_OPTIONS = ("board_upload.flash_size", "board_build.partitions")


def layout(slot):
    def entry(kind, subtype, offset, size, name):
        return struct.pack("<2sBBLL16sL", b"\xaa\x50", kind, subtype, offset,
                           size, name, 0)
    flash, fs = {0x180000: (4, 0xf0000), 0x200000: (8, 0x3e0000),
                 0x300000: (16, 0x9e0000)}[slot]
    rows = [entry(1, 2, 0x9000, 0x5000, b"nvs"), entry(1, 0, 0xe000, 0x2000, b"otadata"),
            entry(0, 16, 0x10000, slot, b"app0"), entry(0, 17, 0x10000 + slot, slot, b"app1"),
            entry(1, 0x82, 0x10000 + 2 * slot, fs, b"spiffs")]
    if flash > 4:
        rows.append(entry(1, 3, flash * 1048576 - 0x10000, 0x10000, b"coredump"))
    return b"".join(rows) + b"\xeb\xeb" + bytes(30)


def sample(release, size=8, chip=0, secret=None, version="17.0.0-devV5"):
    header = bytearray(24)
    header[0] = 0xe9
    header[1] = 6
    header[3] = {4: 0x20, 8: 0x30, 16: 0x40}[size]
    header[12] = chip
    checksum = 5381
    for byte in release.encode():
        checksum = (checksum * 33 + byte) & 0xffffffff
    meta = struct.pack("<II48s48sI3B", 0x57535453, 1, version.encode(), release.encode(),
                       checksum, 0, 15, 2 if chip == 9 else 3)
    app = bytearray(256)
    struct.pack_into("<I", app, 0, 0xABCD5432)
    app[144:176] = bytes(range(32))
    image = bytes(header) + bytes(8) + bytes(app) + meta + b"\x00mcoFrame\x00mcoUtc\x00"
    return image + (b"/v1/device/\x00mcoPower\x00mcoTimers\x00" + secret if secret else b"")


def run_build(*args):
    return subprocess.run([sys.executable, "-B", str(BUILD), *args], capture_output=True, text=True)


def env_options(env):
    return read_envs(INI.read_text())[env]


def electrical(options):
    """The cross-check's view of an env: the checked options and -D values."""
    found = {name: options[name].strip() for name in ELECTRICAL_OPTIONS if name in options}
    words = iter(shlex.split(options.get("build_flags", "")))
    for word in words:
        token = next(words, "") if word == "-D" else word[2:] if word.startswith("-D") else None
        if token is None:
            continue
        name, equals, value = token.partition("=")
        if name in ELECTRICAL_DEFINES:
            found[name] = value if equals else "1"
    return found


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.test",
                    "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                   check=True, capture_output=True)


def triggers_on_tags(workflow):
    """Whether a workflow can start for a tag, read the cautious way: a push
    without a branch filter or with a tag filter, a create or a release event,
    or an `on:` this cannot read all count as yes."""
    lines = workflow.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(r"""(on|'on'|"on")\s*:""", line)), None)
    if start is None:
        return True
    inline = lines[start].split(":", 1)[1].split("#", 1)[0].strip()
    if inline:
        return bool({"push", "create", "release"} & set(re.findall(r"[a-z_]+", inline)))
    # The events are the keys at the first indentation under `on:`, and each
    # holds the deeper lines after it.
    events, current, indent = {}, None, None
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        depth = len(line) - len(line.lstrip())
        if depth == 0:
            break
        if indent is None:
            indent = depth
        if depth <= indent:
            key = re.match(r"\s*([A-Za-z_-]+)\s*:(.*)$", line)
            if depth < indent or not key:
                return True
            current = key.group(1)
            events[current] = [key.group(2).split("#", 1)[0].strip()]
        else:
            events[current].append(line)
    if not events or {"create", "release"} & set(events):
        return True
    if "push" not in events:
        return False
    value, *body = events["push"]
    keys = {re.match(r"\s*([A-Za-z_-]+)\s*:", line).group(1) for line in body
            if re.match(r"\s*([A-Za-z_-]+)\s*:", line)}
    return bool(value) or bool({"tags", "tags-ignore"} & keys) or not {"branches", "branches-ignore"} & keys


class BuildTests(unittest.TestCase):
    def test_rollback_binds_previous_app_digest_to_board_and_installer(self):
        board = "esp32dev_8M"
        build = "a" * 32
        info = dict(brand="WLED", release="ESP32_8M", ver="17.0.0-devV5-mco",
                    mcoFrame=1, mcoBuild=build, arch="esp32", mac="02dead112233", flash=8, opt=1)
        update = for_update(board, info, None)
        old = bytearray(sample("ESP32_8M", version=info["ver"]) + b"mcoBuild\0"
                        + build.encode() + bytes(512))
        old[23] = 1
        digest = hashlib.sha256(old).digest()
        old.extend(digest)
        parts = layout(0x200000)
        manifest = verify_image(board, old, parts, None, parts,
                                replace(update, build_id=build, from_build=None))
        manifest.update(controllerInfoCompared=True, buildId=build,
                        hardwareId=info["mac"], origin=None, psramMiB=0)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "firmware.bin").write_bytes(old)
            def write(**changes):
                (folder / "manifest.json").write_text(json.dumps(dict(manifest, **changes)))
            write()
            with self.assertRaises(ValueError):
                with_rollback(None, board, folder, None)
            with self.assertRaises(ValueError):
                with_rollback(update, "esp32s3dev_8MB_none", folder, None)
            trial = with_rollback(update, board, folder, None)
            self.assertEqual(trial.prior_digest, digest.hex())
            flags = build_options(board, "open", trial)["PLATFORMIO_BUILD_FLAGS"]
            self.assertIn('MCO_PRIOR_DIGEST=\\"' + digest.hex(), flags)
            self.assertIn('MCO_TRIAL_DEVICE=\\"' + info["mac"], flags)
            new = old.replace(build.encode(), trial.build_id.encode())
            with self.assertRaises(ValueError):
                verify_image(board, new, parts, None, parts, trial)
            new += b"mcoRollback\0" + digest.hex().encode() + b"\0" + info["mac"].encode() + b"\0"
            with self.assertRaises(ValueError):
                verify_image(board, new, parts, None, parts, trial)
            new.extend(hashlib.sha256(new).digest())
            self.assertEqual(verify_image(board, new, parts, None, parts, trial)["rollbackDigest"],
                             digest.hex())
            with self.assertRaises(ValueError):
                verify_image(board, new, parts, None, parts, update)
            for change in [dict(buildId="b"*32), dict(hardwareId="02dead112244"),
                           dict(origin="https://other.example"), dict(release="other"),
                           dict(installedLayoutCompared=False), dict(imageSHA256="a"*64)]:
                write(**change)
                with self.assertRaises(ValueError):
                    with_rollback(update, board, folder, None)
            old[-1] ^= 1
            (folder / "firmware.bin").write_bytes(old)
            write(imageSHA256=hashlib.sha256(old).hexdigest())
            with self.assertRaises(ValueError):
                with_rollback(update, board, folder, None)

    def test_optional_stall_restart_and_features_are_bound_to_build(self):
        board = "esp32dev_8M"
        image = sample(PROFILES[board].release(False))
        parts = layout(0x200000)
        self.assertNotIn("MCO_STALL_RECOVERY", json.dumps(build_options(board, "open")))
        self.assertIn("MCO_STALL_RECOVERY=1",
                      build_options(board, "open", stall_recovery=True)["PLATFORMIO_BUILD_FLAGS"])
        self.assertFalse(verify_image(board, image, parts, None)["stallRecovery"])
        with self.assertRaises(ValueError):
            build_options("esp32s3dev_8MB_none", "open", stall_recovery=True)
        with self.assertRaises(ValueError):
            verify_image(board, image, parts, None, stall_recovery=True)
        image += b"mcoRecovery\0mcoDates\0mcoOnce\0mcoRefresh\0mcoHold\0"
        with self.assertRaises(ValueError):
            verify_image(board, image, parts, None)
        manifest = verify_image(board, image, parts, None, stall_recovery=True)
        for feature in ("stallRecovery", "frameControls", "exactDates"):
            self.assertTrue(manifest[feature])

    def test_octa_flags_stay_inside_the_single_matching_environment(self):
        text = INI.read_text()
        body = "[env:before]\nbuild_flags = -D BEFORE\n" + text + "\n; NEXT CONTROLLER\n[env:after]\nbuild_flags = -D AFTER\n"
        profiles = read_envs(body)
        self.assertNotIn("env:before", profiles)
        self.assertNotIn("after", profiles)
        for env, options in profiles.items():
            settings = json.dumps(options)
            self.assertNotIn("BEFORE", settings)
            self.assertNotIn("AFTER", settings)
            self.assertNotIn("NEXT CONTROLLER", settings)
            self.assertEqual(env.startswith(f"mco_{OCTA}_"), "DATA_PINS=1" in options["build_flags"])
        self.assertIn("custom_usermods", profiles[env_name(OCTA, "secure")])
        self.assertEqual(profiles[env_name(OCTA, "secure")]["custom_usermods"].strip(), "McoPower")
        octa = f"[env:{env_name(OCTA, 'secure')}]"
        open_octa = f"[env:{env_name(OCTA, 'open')}]"
        for malformed in (text + text,                                   # every env twice
                          text.replace(octa, "[env:mco_not_octa_secure]"),  # the Octa env missing
                          text.replace(open_octa, open_octa + "\nbuild_flags = -D X\nbuild_flags = -D Y"),
                          text.replace('-D WLED_RELEASE_NAME=\\"MCO_Frame_V4\\"',
                                       '-D WLED_RELEASE_NAME=\\"MCO_Frame_V4\\"\n'
                                       '    -D WLED_RELEASE_NAME=\\"MCO_Frame_V4\\"'),
                          text.replace('\\"MCO_Frame_Cloud_V4\\"', '\\"MCO_Octa_V4\\"'),
                          text + "\n[env:mco_esp32dev_cloud]\nextends = env:esp32dev\n"):
            with self.assertRaises(ValueError):
                read_envs(malformed)

    def test_update_needs_controller_layout_and_private_output(self):
        result = run_build("build", "--env", env_name(OCTA, "open"), "--for-update")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires --installed-info, --installed-partitions and --out", result.stderr)

    def test_update_manifest_and_exact_release_for_every_profile(self):
        for board, profile in PROFILES.items():
            s3 = board.startswith("esp32s3")
            info = dict(brand="WLED", release=profile.upstream_release, ver="16.0.1",
                        arch="ESP32-S3" if s3 else "esp32", mac="02dead112233",
                        flash=profile.flash_mb, opt=15, psrSz=8 if board.endswith("_opi")
                        else 2 if board.endswith("_qspi") else 0)
            device = shared_settings("https://power.example:8443") if profile.cloud else None
            secret = device["HOST"].encode() if device else None
            flavour = "cloud" if device else "open"
            update = for_update(board, info, device)
            self.assertRegex(update.build_id, "^[a-f0-9]{32}$")
            self.assertNotEqual(update.build_id, for_update(board, info, device).build_id)
            options = build_options(board, flavour, update)
            flags = options["PLATFORMIO_BUILD_FLAGS"]
            self.assertIn(update.build_id, flags)
            self.assertIn("WLED_VERSION=17.0.0-devV5-mco", flags)
            # The update keeps the installed release. The env's own release is
            # unflagged, and the installed one is added where no unflag reaches,
            # even when it is the very name the env unflags (platformio.ini:546-547).
            configured = profile.release(bool(secret))
            self.assertEqual(options["PLATFORMIO_BUILD_UNFLAGS"], f'-D WLED_RELEASE_NAME=\\"{configured}\\"')
            self.assertEqual(options["PLATFORMIO_BUILD_SRC_FLAGS"],
                             f'-D WLED_RELEASE_NAME=\\"{profile.upstream_release}\\"')
            self.assertNotIn(configured, flags + options["PLATFORMIO_BUILD_SRC_FLAGS"])
            slot = {4: 0x180000, 8: 0x200000, 16: 0x300000}[profile.flash_mb]
            parts = layout(slot)
            raw = sample(profile.upstream_release, profile.flash_mb, 9 if s3 else 0, secret,
                         version="17.0.0-devV5-mco")
            image = raw + (b"mcoCloud\0" if device else b"") + b"mcoBuild\0" + update.build_id.encode() + bytes(512)
            manifest = verify_image(board, image, parts, secret, parts, update)
            self.assertEqual(manifest["hardwareId"], info["mac"])
            self.assertEqual(manifest["fromVersion"], info["ver"])
            self.assertIsNone(manifest["fromBuild"])
            self.assertEqual(manifest["buildId"], update.build_id)
            self.assertEqual(manifest["release"], profile.upstream_release)
            self.assertEqual(manifest["psramMiB"], info["psrSz"])
            self.assertEqual(manifest["origin"], "https://power.example:8443" if device else None)
            self.assertTrue(manifest["installedLayoutCompared"])
            self.assertEqual(manifest["wledVersion"], "17.0.0-devV5-mco")
            for bad in (image.replace(update.build_id.encode(), b"z" * 32),
                        image.replace(b"mcoBuild", b"notBuild"), image.replace(b"-mco", bytes(4)),
                        image.replace(profile.upstream_release.encode(), b"wrong"),
                        image[:1] + b"\0" + image[2:], image[:1] + b"\x11" + image[2:],
                        image[:600],
                        image[:392] + bytes(4) + image[396:],  # invalid WLED metadata checksum
                        image[:396] + bytes(3) + image[399:],  # unknown minimum source
                        image + bytes(slot - len(image) - 5), image[:24] + bytes(1024) + image[24:]):
                with self.assertRaises(ValueError):
                    verify_image(board, bad, parts, secret, parts, update)
            with self.assertRaises(ValueError):
                verify_image(board, image, parts, secret, None, update)
        # An update to the env's own release changes no release flag at all.
        same = for_update("esp32dev_8M", dict(brand="WLED", release="MCO_Frame_ESP32_8M", ver="17.0.0-devV5",
                                              arch="esp32", mac="02dead112233", flash=8, opt=1, mcoFrame=1), None)
        options = build_options("esp32dev_8M", "open", same)
        self.assertNotIn("PLATFORMIO_BUILD_UNFLAGS", options)
        self.assertNotIn("PLATFORMIO_BUILD_SRC_FLAGS", options)

    def test_update_rejects_bad_source_downgrades_and_removing_cloud(self):
        board = "esp32dev_8M"
        info = dict(brand="WLED", release="ESP32_8M", ver="17.0.0-devV5",
                    arch="esp32", mac="02dead112233", flash=8, opt=1)
        device = shared_settings("https://power.example")
        for invalid in (dict(mac="ffffffffffff"), dict(brand="MCO-SIM"), dict(opt=14),
                        dict(opt=True), dict(opt=65537), dict(ver=""), dict(ver="17.0.0-devV5-mco"),
                        dict(ver="18.0.0"), dict(ver="16.0.1", mcoBuild="a"*32, mcoFrame=1),
                        dict(ver="0.15.2"), dict(ver="17.0.0"), dict(mcoBuild=None),
                        dict(mcoBuild="invalid"), dict(mcoFrame=0), dict(mcoPower=False),
                        dict(release="ESP32_16M"), dict(release="ESP32_8M\"\n")):
            with self.assertRaises(ValueError):
                for_update(board, dict(info, **invalid), device)
        for cloud in (dict(mcoFrame=1, mcoPower=0), dict(release="MCO_Frame_Cloud_ESP32_8M")):
            with self.assertRaises(ValueError):
                for_update(board, dict(info, **cloud), None)
        current = dict(info, ver="17.0.0-devV5-mco", mcoBuild="a"*32, mcoFrame=2, mcoPower=1,
                       mcoCloud=dict(host="power.example", port=443, on=True, state=2))
        update = for_update(board, current, device)
        self.assertEqual(update.from_build, current["mcoBuild"])
        self.assertEqual(update.origin, "https://power.example")
        self.assertNotEqual(update.from_build, update.build_id)
        frame = dict(info, release="MCO_Frame_ESP32_8M", mcoFrame=2)
        self.assertEqual(for_update(board, frame, device).release, frame["release"])

    def test_an_update_never_crosses_between_kinds_of_registration(self):
        board = "esp32dev_8M"
        stock = dict(brand="WLED", release="ESP32_8M", ver="17.0.0-devV5",
                     arch="esp32", mac="02dead112233", flash=8, opt=1)
        shared = shared_settings("https://power.example")
        # A box running an image with its own kit compiled in, from before
        # credentials left the image. A shared image would lose its phones.
        own = dict(stock, ver="17.0.0-devV5-mco", mcoBuild="a"*32, mcoFrame=2, mcoPower=1)
        cloud = lambda on: dict(own, mcoCloud=dict(host="power.example", port=443, on=on, state=0))  # noqa: E731
        for info in (stock, cloud(True), cloud(False)):
            self.assertEqual(for_update(board, info, shared).origin, "https://power.example")
        for info, why in ((own, "its own kit"), (dict(own, mcoPower=0), "its own kit"),
                          (dict(own, mcoLock=1), "locked"), (dict(cloud(True), mcoLock=1), "locked")):
            with self.assertRaisesRegex(ValueError, why):
                for_update(board, info, shared)

    def test_a_registered_controller_stays_with_its_server(self):
        board = "esp32dev_8M"
        def info(**cloud):
            return dict(brand="WLED", release="MCO_Frame_Cloud_ESP32_8M", ver="17.0.0-devV5-mco", arch="esp32",
                        mac="02dead112233", flash=8, opt=1, mcoBuild="a"*32, mcoFrame=2, mcoPower=2,
                        mcoCloud=dict(dict(host="relay.example.test", port=443, on=True, state=2), **cloud))
        here = shared_settings("https://relay.example.test")
        self.assertEqual(for_update(board, info(), here).origin, "https://relay.example.test")
        self.assertEqual(for_update(board, info(port=8443), shared_settings("https://relay.example.test:8443")).origin,
                         "https://relay.example.test:8443")
        for cloud, target in ((dict(), "https://other.example.test"), (dict(), "https://relay.example.test:8443"),
                              (dict(port=8443), "https://relay.example.test"), (dict(host=None), "https://relay.example.test"),
                              (dict(on=None), "https://other.example.test")):
            with self.assertRaisesRegex(ValueError, "another server"):
                for_update(board, info(**cloud), shared_settings(target))
        # Nobody registered it yet, so there is nothing to lose.
        for_update(board, info(on=False), shared_settings("https://other.example.test"))

    # --- No credential in any image (the project's decision record) --------

    def test_device_kit_option_is_gone(self):
        # Per-board token images are dropped: there is no option to ask for one.
        cloud = env_name("esp32dev_8M", "cloud")
        for args in (["--device", "x"],
                     ["--relay", "https://relay.example.test", "--device", "kit.json"],
                     ["--relay", "https://relay.example.test", "--ca", str(RELAY_ROOTS)]):
            made = run_build("build", "--env", cloud, *args)
            self.assertEqual(made.returncode, 2, (args, made.stderr))
            self.assertIn("unrecognized arguments", made.stderr, args)
        self.assertFalse(hasattr(build, "private_settings"))

    def test_image_with_device_token_is_refused(self):
        board = "esp32dev_8M"
        parts = layout(0x200000)
        opened = sample(PROFILES[board].release(False))
        host = b"relay.example.test"
        cloud = sample(PROFILES[board].release(True), secret=host) + b"mcoCloud\0"
        verify_image(board, opened, parts, None)
        verify_image(board, cloud, parts, host)
        for name in (TOKEN, b"DEVICE_TOKEN"):
            for image, secret in ((opened, None), (cloud, host)):
                for marked in (image + name + b"\0", name + image):
                    with self.assertRaisesRegex(ValueError, "credential"):
                        verify_image(board, marked, parts, secret)

    def test_no_firmware_source_names_a_device_token(self):
        # Identity.h, the board's own credential in NVS, is the only source.
        forbidden = re.compile(re.escape(TOKEN) + rb"|\bMCO_MAC\b")
        found = [path.relative_to(ROOT).as_posix()
                 for folder in ("usermods", "wled00") for path in sorted((ROOT / folder).rglob("*"))
                 if path.is_file() and forbidden.search(path.read_bytes())]
        self.assertEqual(found, [])

    def test_sha256sums_lists_every_file_written_out(self):
        image = sample(PROFILES[OCTA].release(True), size=16) + b"firmware"
        manifest = {"imageSHA256": hashlib.sha256(image).hexdigest(), "board": "x"}
        for shared, first_install, names in ((True, True, ["firmware.bin", "manifest.json", "factory.bin"]),
                                             (True, False, ["firmware.bin", "manifest.json"]),
                                             (False, True, ["firmware.bin", "manifest.json"])):
            with tempfile.TemporaryDirectory() as tmp:
                built, out = Path(tmp) / "build", Path(tmp) / "out"
                built.mkdir()
                (built / "firmware.factory.bin").write_bytes(bytes(0x10000) + image)
                build.write_out(out, built, image, manifest, shared=shared, first_install=first_install)
                listed = [line.split("  ", 1) for line in (out / "SHA256SUMS").read_text().splitlines()]
                self.assertEqual([name for _, name in listed], names)
                for digest, name in listed:
                    self.assertEqual(digest, hashlib.sha256((out / name).read_bytes()).hexdigest(), name)
                self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(names + ["SHA256SUMS"]))

    def test_a_shared_first_install_needs_its_factory_bin(self):
        # Only the platform's post-action on firmware.bin writes
        # firmware.factory.bin, and a build taken from the cache skips it.
        image = sample(PROFILES[OCTA].release(True), size=16) + b"firmware"
        manifest = {"imageSHA256": hashlib.sha256(image).hexdigest()}
        for factory in (None, bytes(0x10000) + image[:-1] + b"X", bytes(0x1000) + image):
            with tempfile.TemporaryDirectory() as tmp:
                built, out = Path(tmp) / "build", Path(tmp) / "out"
                built.mkdir()
                if factory is not None:
                    (built / "firmware.factory.bin").write_bytes(factory)
                with self.assertRaisesRegex(ValueError, "factory.bin|first-install"):
                    build.write_out(out, built, image, manifest, shared=True, first_install=True)
                with self.assertRaisesRegex(ValueError, "factory.bin|first-install"):
                    build.first_install_image(built, image)
                # Nothing is written out for a build that cannot be installed.
                self.assertFalse(out.exists())
                # An update, or an open image, has no first install to miss.
                build.write_out(out, built, image, manifest, shared=True, first_install=False)
                self.assertFalse((out / "factory.bin").exists())

    def test_a_first_install_build_starts_without_the_cache_or_old_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            built = Path(tmp) / "build"
            built.mkdir()
            for name in ("firmware.bin", "firmware.factory.bin", "firmware.elf"):
                (built / name).write_bytes(b"old")
            with build.first_install_build(built, True) as options:
                cache = Path(options["PLATFORMIO_BUILD_CACHE_DIR"])
                self.assertEqual(sorted(options), ["PLATFORMIO_BUILD_CACHE_DIR"])
                self.assertTrue(cache.is_dir() and not any(cache.iterdir()))
                self.assertNotIn(ROOT, cache.resolve().parents)
                # Gone, so the post-action must make both again.
                self.assertEqual(sorted(p.name for p in built.iterdir()), ["firmware.elf"])
                (cache / "object").write_bytes(b"x")
            self.assertFalse(cache.exists())
            # Removed after a failed build too.
            with self.assertRaises(RuntimeError):
                with build.first_install_build(built, True) as options:
                    cache = Path(options["PLATFORMIO_BUILD_CACHE_DIR"])
                    raise RuntimeError("the compile failed")
            self.assertFalse(cache.exists())
            # Anything else builds as before, with the shared cache.
            (built / "firmware.bin").write_bytes(b"old")
            with build.first_install_build(built, False) as options:
                self.assertEqual(options, {})
            self.assertTrue((built / "firmware.bin").exists())
        # The caller's own cache setting never reaches PlatformIO.
        self.assertEqual(pio_environment({"PLATFORMIO_BUILD_CACHE_DIR": "/elsewhere"}, {})[0], {})

    def test_the_secure_mark_is_the_one_a_box_looks_for(self):
        # OtherSlot.h's mark, with its NUL, and only the lock includes it, so
        # only a secure image can carry it.
        header = (MCO_POWER / "OtherSlot.h").read_text()
        found = re.findall(r'constexpr char secureImageMark\[\] = "([^"]*)";', header)
        self.assertEqual([found[0].encode() + b"\0"] if found else found, [SECURE_MARK])
        including = sorted(path.name for path in MCO_POWER.iterdir()
                           if path.is_file() and '#include "OtherSlot.h"' in path.read_text())
        self.assertEqual(including, ["BoxLock.h"])
        power = (MCO_POWER / "McoPower.cpp").read_text()
        self.assertEqual(power.count('#include "BoxLock.h"'), 1)
        self.assertIn('#ifdef MCO_SECURE\n#include "BoxLock.h"', power)

    def test_a_locked_image_is_never_an_ordinary_update(self):
        for extra in (["--for-update"], ["--rollback-from", "x"]):
            made = run_build("build", "--env", env_name("esp32dev_8M", "secure"),
                             "--relay", "https://power.example", *extra)
            self.assertEqual(made.returncode, 2)
            self.assertIn("cannot replace ordinary firmware", made.stderr)

    def test_build_variants_are_separate(self):
        original = INI.read_bytes()
        for flavour in FLAVOURS:
            power = flavour != "open"
            settings = env_options(env_name(OCTA, flavour))
            text = json.dumps(settings)
            self.assertIn("MCO_Frame", settings["build_flags"])
            self.assertIn("WLED_NTP_ENABLED=true", settings["build_flags"])
            self.assertIn("DATA_PINS=1", settings["build_flags"])
            self.assertEqual(settings.get("custom_usermods", "").strip() == "McoPower", power)
            self.assertEqual("platform_pioarduino" in settings.get("platform", ""), power)
            self.assertNotIn("TOKEN", text)
            self.assertNotIn("TOKEN", json.dumps(build_options(OCTA, flavour)))
        self.assertEqual(original, INI.read_bytes())

    def test_generic_profiles_use_pinned_defaults_without_octa_pins(self):
        self.assertIn("esp32dev", PROFILES)
        self.assertIn("esp32dev_8M", PROFILES)
        self.assertIn("esp32s3dev_16MB_opi", PROFILES)
        names = {}
        profiles = read_envs(INI.read_text())
        for board, profile in PROFILES.items():
            for flavour in FLAVOURS:
                power = flavour != "open"
                if power and not profile.cloud:
                    with self.assertRaises(ValueError):
                        profile.release(power)
                    with self.assertRaises(ValueError):
                        parse_env(f"mco_{board}_{flavour}")
                    self.assertNotIn(f"mco_{board}_{flavour}", profiles)
                    continue
                options = profiles[env_name(board, flavour)]
                body = "\n".join(f"{key} = {value}" for key, value in options.items()) + "\n"
                release = profile.release(power)
                self.assertIn(release, body)
                # One release name per kind of image: secure differs from cloud
                # only in the header build.py writes, never in its release.
                self.assertEqual(names.setdefault(release, (board, power)), (board, power))
                if board == OCTA:
                    continue
                self.assertIn("extends = env:" + board + "\n", body)
                self.assertIn("${env:" + board + ".build_flags}", body)
                self.assertIn("${env:" + board + ".build_unflags}", body)
                self.assertNotIn("DATA_PINS", body)
                self.assertNotIn("WLED_ETH_DEFAULT", body)
                self.assertNotIn("MCO_Octa_V4", body)
                self.assertNotIn("board_build.partitions", body)
                self.assertEqual("McoPower" in body, power)
        self.assertEqual(len(names), sum(2 if p.cloud else 1 for p in PROFILES.values()))
        for unknown in ("unknown", "mco_unknown_open", "mco_esp32dev_closed", "esp32dev_8M", "mco_octa_v4"):
            with self.assertRaises(ValueError):
                parse_env(unknown)

    def test_only_matching_images_and_layouts_can_leave_the_build_tree(self):
        board = "esp32dev_8M"
        release = "MCO_Frame_Cloud_ESP32_8M"
        host = b"relay.example.test"
        image = sample(release, secret=host) + b"mcoCloud\0"
        expected = layout(0x200000)
        manifest = verify_image(board, image, expected, host)
        self.assertEqual(manifest["board"], board)
        self.assertEqual(manifest["otaSlotBytes"], 2097152)
        self.assertEqual(manifest["imageBytes"], len(image))
        self.assertEqual(manifest["wledVersion"], "17.0.0-devV5")
        self.assertEqual(manifest["psram"], "none")
        self.assertFalse(manifest["installedLayoutCompared"])
        confirmed = verify_image(board, image, expected, host, expected + b"\xff" * 32)
        self.assertTrue(confirmed["installedLayoutCompared"])
        with self.assertRaises(ValueError):
            verify_image(board, image, expected, host, layout(0x180000))
        bad_cases = [
            (image, layout(0x300000), host),
            (image, expected[:64] + expected[96:], host),
            (image, expected[:90], host),
            (image, expected.replace(b"spiffs", b"random"), host),
            (image + bytes(2097152), expected, host),
            (sample(release, chip=9, secret=host) + b"mcoCloud\0", expected, host),
            (sample(release, size=4, secret=host) + b"mcoCloud\0", expected, host),
            (sample("MCO_Octa_V4", secret=host) + b"mcoCloud\0", expected, host),
            (image, expected, None),
            (image, expected, b"other.example.test"),
            (image.replace(b"mcoPower", b"mismatch"), expected, host),
            (image.replace(b"mcoTimers", b"noTimers!"), expected, host),
            (image[:0x20] + bytes(4) + image[0x24:], expected, host),
            (image[:0xB0] + bytes(32) + image[0xD0:], expected, host),
            # A cloud image without mcoCloud would be one with its own kit inside.
            (image.replace(b"mcoCloud", b"notCloud"), expected, host),
            # Only a secure image carries the mark a box keeps in its other slot.
            (image + SECURE_MARK, expected, host),
        ]
        for binary, partitions, secret in bad_cases:
            with self.assertRaises(ValueError):
                verify_image(board, binary, partitions, secret)
        verify_image("esp32dev", sample("MCO_Frame_ESP32_4M", size=4),
                     layout(0x180000), None)
        with self.assertRaises(ValueError):
            verify_image("esp32dev", sample("MCO_Frame_ESP32_4M", size=4) + SECURE_MARK,
                         layout(0x180000), None)
        s3 = verify_image("esp32s3dev_16MB_opi", sample("MCO_Frame_S3_16M_opi", size=16, chip=9),
                          layout(0x300000), None)
        self.assertEqual(s3["psram"], "opi")

    def test_free_psram_cannot_establish_a_no_psram_profile(self):
        info = dict(brand="WLED", release="ESP32_8M", arch="esp32",
                    flash=8, mac="aabbccddeeff")
        for bad in (dict(psram=431200), dict(psram=0), dict(psram=1, psrSz=0)):
            with self.assertRaises(ValueError):
                check_controller("esp32dev_8M", {**info, **bad})

    def test_offline_info_rejects_other_device_or_memory_configuration(self):
        board = "esp32s3dev_8MB_opi"
        mac = "aabbccddeeff"
        info = dict(brand="WLED", release="ESP32-S3_8MB_opi", arch="ESP32-S3",
                    flash=8, psrSz=8, mac=mac)
        check_controller(board, info)
        check_controller(board, dict(info, release="MCO_Frame_Cloud_S3_8M_opi"))
        for bad in (dict(brand="MCO-SIM"), dict(release="ESP32-S3_8MB_qspi"),
                    dict(arch="esp32"), dict(flash=16), dict(psrSz=0), dict(psrSz=33),
                    dict(mac="000000000000"), dict(mac="AABBCCDDEEFF"), dict(mac=None)):
            with self.assertRaises(ValueError):
                check_controller(board, {**info, **bad})
        for name in ("esp32dev", "esp32dev_8M", OCTA):
            profile = PROFILES[name]
            check_controller(name, dict(brand="WLED", release=profile.upstream_release,
                                        arch="esp32", flash=profile.flash_mb, mac=mac))

    def test_every_tool_spells_a_server_the_same(self):
        host = "https://relay.example.test"
        self.assertEqual(canonical_origin(host), host)
        self.assertEqual(canonical_origin(host + ":443"), host)
        self.assertEqual(canonical_origin(host + ":8443"), host + ":8443")
        self.assertEqual(shared_settings(host), shared_settings(host + ":443"))
        self.assertNotEqual(shared_settings(host), shared_settings(host + ":8443"))
        for bad in (host + ":443/", host + ":0", "http://relay.example.test:443", host + ":0443"):
            with self.assertRaises(ValueError):
                canonical_origin(bad)

    def test_shared_image_names_a_server_and_holds_no_credential(self):
        self.assertEqual(shared_settings("https://cloud.example.com"),
                         dict(HOST="cloud.example.com", PORT=443))
        for bad in ("http://cloud.example.com", "https://10.0.0.1", "https://cloud.example.com/x",
                    "https://u@cloud.example.com", "cloud.example.com", ""):
            with self.assertRaises(ValueError):
                shared_settings(bad)
        roots = RELAY_ROOTS
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "McoPrivate.h"
            secret = write_private_header(dest, shared_settings("https://cloud.example.com"), roots, None)
            header = dest.read_text()
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
            # A second build replaces the header of the first.
            write_private_header(dest, shared_settings("https://cloud.example.com:8443"), roots, None)
            self.assertIn("8443", dest.read_text())
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["McoPrivate.h"])
        self.assertEqual(secret, b"cloud.example.com")
        self.assertEqual(header.count("BEGIN CERTIFICATE"), 2)
        for private in ("MCO_MAC", "DEVICE_TOKEN", "MCO_SHARED"):
            self.assertNotIn(private, header)
        # The header names a server and nothing else: a per-board kit's fields
        # are refused, and nothing is written.
        for kit in (dict(HOST="a.example", PORT=443, MAC="001122334455", DEVICE_TOKEN="x" * 43),
                    dict(HOST="a.example", PORT=443, DEVICE_TOKEN="x" * 43), dict(HOST="a.example")):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(ValueError, "credential"):
                    write_private_header(Path(tmp) / "McoPrivate.h", kit, roots, None)
                self.assertEqual(list(Path(tmp).iterdir()), [])
        release = PROFILES[OCTA].release(True)
        image = sample(release, size=16, secret=secret)
        parts = layout(0x300000)
        self.assertTrue(verify_image(OCTA, image + b"mcoCloud", parts, secret)["shared"])
        # A build must say whether it locks the box, and the image must agree.
        keys = ["04" + "11" * 64, "04" + "22" * 64]
        lock = dict(board=PROFILES[OCTA].box_board, security=3, keys=keys, server="cloud.example.com:443")
        points = b"".join(map(bytes.fromhex, keys))
        locked = b"mcoBoxX-MCO-SealedmcoServer=cloud.example.com:443\0" + SECURE_MARK
        made = verify_image(OCTA, image + locked + points, parts, secret, secure=lock)
        self.assertEqual((made["secure"], made["security"], made["updateKeys"]), (True, 3, keys))
        for body, secure in ((image + locked, None), (image + b"mcoCloud" + points, lock),
                             (image + locked + points[:65], lock),
                             (image + locked + points, dict(lock, server="cloud.example.com:8443")),
                             (image + b"mcoBoxX-MCO-Sealed" + points, lock), (image + b"mcoBox" + points, lock),
                             (image + locked + b"mcoCloud" + points, lock),
                             (image + locked + b"X-MCO-Tunnel" + points, lock),
                             # Without the mark a box keeps in its other slot,
                             # and the mark in an unlocked cloud image.
                             (image + locked.replace(SECURE_MARK, b"") + points, lock),
                             (image + locked.replace(SECURE_MARK, b"mcoSecureImag\0") + points, lock),
                             (image + b"mcoCloud" + SECURE_MARK, None)):
            with self.assertRaises(ValueError):
                verify_image(OCTA, body, parts, secret, secure=secure)
        # An unlocked cloud image must report its registration (mcoCloud).
        with self.assertRaises(ValueError):
            verify_image(OCTA, image, parts, secret)

    def test_every_board_keeps_the_box_board_name_the_original_compiled(self):
        # MCO_BOARD and the manifest's board go into the signed release header,
        # which a box compares with its own (SignedUpdate.h). Env names may
        # change; these values may not.
        self.assertEqual({board: profile.box_board for board, profile in PROFILES.items()}, {
            "octa_v4": "quinled_octa_v4_ucs7604", "esp32dev": "esp32dev", "esp32dev_8M": "esp32dev_8M",
            "esp32dev_16M": "esp32dev_16M", "esp32s3dev_8MB_none": "esp32s3dev_8MB_none",
            "esp32s3dev_8MB_opi": "esp32s3dev_8MB_opi", "esp32s3dev_8MB_qspi": "esp32s3dev_8MB_qspi",
            "esp32s3dev_16MB_opi": "esp32s3dev_16MB_opi"})
        for profile in PROFILES.values():
            self.assertLessEqual(len(profile.box_board), 31)  # 32 zero-padded bytes in the header
        octa = PROFILES[OCTA]
        image = sample(octa.release(False), size=16) + b"mcoDates\0mcoOnce\0mcoHold\0mcoRefresh\0"
        self.assertEqual(verify_image(OCTA, image, layout(0x300000), None)["board"], "quinled_octa_v4_ucs7604")
        inputs = build_inputs(env_name(OCTA, "secure"), shared_settings("https://relay.example.test"), RELAY_ROOTS,
                              dict(board=octa.box_board, security=1, keys=["04" + "11" * 64, "04" + "22" * 64],
                                   server="relay.example.test:443"), None)
        self.assertEqual(inputs["board"], "quinled_octa_v4_ucs7604")
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "McoPrivate.h"
            write_private_header(dest, shared_settings("https://relay.example.test"), RELAY_ROOTS,
                                 dict(board=octa.box_board, security=1, keys=inputs["updateKeys"]))
            self.assertIn('#define MCO_BOARD "quinled_octa_v4_ucs7604"', dest.read_text())

    def test_a_callers_platformio_settings_never_change_an_image(self):
        caller = {"PATH": "/bin", "HOME": "/home/x", "PLATFORMIO_CORE_DIR": "/core",
                  "PLATFORMIO_BUILD_FLAGS": "-D EVIL", "PLATFORMIO_BUILD_UNFLAGS": "-D WLED_RELEASE_NAME",
                  "PLATFORMIO_BUILD_SRC_FLAGS": "-D X", "PLATFORMIO_BUILD_SRC_FILTER": "-<*>",
                  "PLATFORMIO_BUILD_DIR": "/elsewhere", "PLATFORMIO_SRC_DIR": "/other/src",
                  "PLATFORMIO_EXTRA_SCRIPTS": "pre:evil.py", "PLATFORMIO_LIB_EXTRA_DIRS": "/libs",
                  "PLATFORMIO_INCLUDE_DIR": "/inc", "PLATFORMIO_WORKSPACE_DIR": "/ws"}
        env, dropped = pio_environment(caller, {"PLATFORMIO_BUILD_FLAGS": "-D MCO_STALL_RECOVERY=1"})
        self.assertEqual(env, {"PATH": "/bin", "HOME": "/home/x", "PLATFORMIO_CORE_DIR": "/core",
                               "PLATFORMIO_BUILD_FLAGS": "-D MCO_STALL_RECOVERY=1"})
        self.assertEqual(dropped, sorted(set(caller) - {"PATH", "HOME", "PLATFORMIO_CORE_DIR"}))
        self.assertEqual(pio_environment({"PATH": "/bin"}, {}), ({"PATH": "/bin"}, []))

    def test_build_checks_the_tree_before_it_compiles(self):
        stderr = io.StringIO()
        with patch.object(build, "check_tree", side_effect=ValueError("Commit or remove these changes first")) as tree, \
                patch.object(build, "pio", side_effect=AssertionError("compiled")) as compiler, \
                patch.object(build, "write_private_header", side_effect=AssertionError("wrote")), \
                redirect_stderr(stderr), self.assertRaises(SystemExit) as made:
            build.main(["build", "--env", env_name("esp32dev_8M", "cloud"), "--relay", "https://relay.example.test"])
        self.assertEqual(made.exception.code, 2)
        tree.assert_called_once_with(ROOT)
        compiler.assert_not_called()
        self.assertIn("Commit or remove these changes first", stderr.getvalue())

    # --- Profiles, the tree and CI (new with the fork) ---------------------

    def test_profiles_match_eligibility(self):
        # The TLS toolchain exceeds the 4 MB OTA slot, so cloud and secure
        # need 8 MB or more. The ini holds exactly these envs, no others.
        expected = []
        for board, profile in PROFILES.items():
            self.assertIn(profile.flash_mb, (4, 8, 16))
            self.assertEqual(profile.cloud, profile.flash_mb >= 8)
            self.assertEqual(profile.flavours, FLAVOURS if profile.flash_mb >= 8 else ("open",))
            expected += [f"mco_{board}_{flavour}" for flavour in profile.flavours]
            for flavour in profile.flavours:
                self.assertEqual(parse_env(env_name(board, flavour)), (board, flavour))
        self.assertEqual(envs(), expected)
        self.assertEqual(sorted(read_envs(INI.read_text())), sorted(expected))
        self.assertEqual(PROFILES["esp32dev"].flavours, ("open",))
        self.assertEqual(len(expected), 22)
        listed = run_build("list")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertEqual(listed.stdout.split(), expected)

    def test_every_octa_env_declares_the_same_electrical_values(self):
        # The other repository's scripts/check-mco-for-wled.sh compares
        # mco_octa_v4_secure with its own Octa profile. Here the three Octa
        # envs must agree with each other, each declaring every value itself.
        profiles = read_envs(INI.read_text())
        values = [electrical(profiles[env_name(OCTA, flavour)]) for flavour in FLAVOURS]
        self.assertEqual(sorted(values[0]), sorted(ELECTRICAL_DEFINES + ELECTRICAL_OPTIONS))
        for other in values[1:]:
            self.assertEqual(other, values[0])
        self.assertEqual(values[0]["board_upload.flash_size"], "16MB")
        # The checker's own parser must read the file too.
        config = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";",))
        config.read_string(INI.read_text())
        self.assertIn(f"env:{env_name(OCTA, 'secure')}", config)

    def test_build_refuses_a_dirty_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            (repo / ".gitignore").write_text("usermods/McoPower/McoPrivate.h\n")
            (repo / "usermods/McoPower").mkdir(parents=True)
            (repo / "tracked.txt").write_text("one\n")
            git(repo, "add", ".gitignore", "tracked.txt")
            git(repo, "commit", "-q", "-m", "first")
            check_tree(repo)
            # The generated header is the one change a build may leave.
            (repo / "usermods/McoPower/McoPrivate.h").write_text("#pragma once\n")
            check_tree(repo)
            (repo / ".gitignore").write_text("")
            with self.assertRaisesRegex(ValueError, ".gitignore"):
                check_tree(repo)
            git(repo, "add", ".gitignore")
            git(repo, "commit", "-q", "-m", "no ignores")
            check_tree(repo)  # untracked McoPrivate.h alone is still allowed
            (repo / "tracked.txt").write_text("two\n")
            with self.assertRaisesRegex(ValueError, "tracked.txt"):
                check_tree(repo)
            (repo / "tracked.txt").write_text("one\n")
            (repo / "new.txt").write_text("")
            with self.assertRaisesRegex(ValueError, "new.txt"):
                check_tree(repo)
            (repo / "new.txt").unlink()
            # A private PlatformIO override is git-ignored upstream, but it would
            # change the build, so the manifest's commit would not describe it.
            for name in ("platformio_override.ini", "platformio_release.ini"):
                (repo / name).write_text("[env:x]\n")
                git(repo, "add", "-f", name)
                git(repo, "commit", "-q", "-m", name)
                with self.assertRaisesRegex(ValueError, name):
                    check_tree(repo)
                git(repo, "rm", "-q", name)
                git(repo, "commit", "-q", "-m", "drop " + name)
            check_tree(repo)
            self.assertEqual(source_of(repo)["tag"], None)
            git(repo, "tag", "mco-0.0.1")
            head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                                  text=True, check=True).stdout.strip()
            self.assertEqual(source_of(repo), {"tag": "mco-0.0.1", "commit": head})
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            check_tree(Path(tmp))  # not a git checkout: nothing proves the source

    def test_relay_and_keys_follow_the_flavour(self):
        key = ["--update-key", str(ROOT / "mco/BASE")]
        for args, why in (
                (["--env", env_name("esp32dev_8M", "cloud")], "--relay"),
                (["--env", env_name("esp32dev_8M", "secure")], "--relay"),
                (["--env", env_name("esp32dev_8M", "secure"), "--relay", "https://relay.example.test"],
                 "two different"),
                (["--env", env_name("esp32dev_8M", "secure"), "--relay", "https://relay.example.test", *key, *key],
                 "two different"),
                (["--env", env_name("esp32dev_8M", "cloud"), "--relay", "https://relay.example.test", *key],
                 "--update-key"),
                (["--env", env_name("esp32dev_8M", "cloud"), "--relay", "https://relay.example.test",
                  "--security", "2"], "--security"),
                (["--env", env_name("esp32dev_8M", "open"), "--relay", "https://relay.example.test"], "--relay"),
                (["--env", env_name("esp32dev", "cloud"), "--relay", "https://relay.example.test"], "unknown env"),
                (["--env", env_name("esp32dev_8M", "cloud"), "--relay", "http://relay.example.test"],
                 "Invalid relay origin"),
                (["--env", env_name(OCTA, "open"), "--stall-recovery"], "generic ESP32"),
                (["--env", env_name("esp32dev_8M", "open"), "--out", str(ROOT / "mco/out")], "outside"),
        ):
            made = run_build("build", *args)
            self.assertEqual(made.returncode, 2, (args, made.stderr))
            self.assertIn(why, made.stderr, args)

    def test_manifest_names_its_source_and_public_inputs(self):
        keys = ["04" + "11" * 64, "04" + "22" * 64]
        secure = dict(board="esp32dev_8M", security=4, keys=keys, server="relay.example.test:8443")
        made = build_inputs(env_name("esp32dev_8M", "secure"), shared_settings("https://relay.example.test:8443"),
                            RELAY_ROOTS, secure, None, stall_recovery=True)
        self.assertEqual(made, {
            "env": "mco_esp32dev_8M_secure", "board": "esp32dev_8M", "flavour": "secure",
            "relay": {"host": "relay.example.test", "port": 8443},
            "ca": {"file": "usermods/McoPower/relay-roots.pem",
                   "sha256": hashlib.sha256(RELAY_ROOTS.read_bytes()).hexdigest()},
            "security": 4, "updateKeys": keys, "stallRecovery": True, "rollback": False,
            "update": None,
        })
        opened = build_inputs(env_name(OCTA, "open"), None, None, None, None)
        self.assertEqual((opened["relay"], opened["ca"], opened["security"], opened["updateKeys"]),
                         (None, None, None, None))
        # An update's binding is an input too. No input is a credential.
        settings = shared_settings("https://relay.example.test")
        info = dict(brand="WLED", release="ESP32_8M", ver="17.0.0-devV5", arch="esp32",
                    mac="001122334455", flash=8, opt=1)
        update = for_update("esp32dev_8M", info, settings)
        cloud = build_inputs(env_name("esp32dev_8M", "cloud"), settings, RELAY_ROOTS, None, update)
        self.assertNotIn("TOKEN", json.dumps(cloud))
        self.assertNotIn("deviceKit", cloud)
        self.assertEqual(cloud["ca"]["file"], "usermods/McoPower/relay-roots.pem")
        self.assertEqual(cloud["update"]["buildId"], update.build_id)
        self.assertEqual(cloud["update"]["release"], "ESP32_8M")
        self.assertEqual(cloud["update"]["origin"], "https://relay.example.test")
        self.assertEqual(PIN, (ROOT / "mco/BASE").read_text().split()[0])

    def test_verify_reads_what_the_build_recorded(self):
        board = "esp32dev_8M"
        keys = ["04" + "11" * 64, "04" + "22" * 64]
        host = b"relay.example.test"
        image = (sample(PROFILES[board].release(True), secret=host)
                 + b"mcoBoxX-MCO-SealedmcoServer=relay.example.test:443\0" + SECURE_MARK
                 + b"".join(map(bytes.fromhex, keys))
                 + b"mcoDates\0mcoOnce\0mcoHold\0mcoRefresh\0")
        inputs = build_inputs(env_name(board, "secure"), shared_settings("https://relay.example.test"),
                              RELAY_ROOTS, dict(board=board, security=1, keys=keys, server="relay.example.test:443"),
                              None)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "firmware.bin").write_bytes(image)
            (folder / "partitions.bin").write_bytes(layout(0x200000))
            with self.assertRaisesRegex(ValueError, "build.py build"):
                verify_build_dir(env_name(board, "secure"), folder)
            (folder / "mco-inputs.json").write_text(json.dumps(inputs))
            manifest = verify_build_dir(env_name(board, "secure"), folder)
            self.assertEqual((manifest["secure"], manifest["origin"], manifest["inputs"]),
                             (True, "https://relay.example.test", inputs))
            self.assertEqual(manifest["imageBytes"], len(image))
            with self.assertRaisesRegex(ValueError, "another env"):
                verify_build_dir(env_name(board, "cloud"), folder)
            (folder / "mco-inputs.json").write_text(json.dumps(dict(inputs, updateKeys=["04" + "33" * 64, keys[1]])))
            with self.assertRaises(ValueError):
                verify_build_dir(env_name(board, "secure"), folder)
            # An image without one-time dates or frame controls never leaves.
            (folder / "mco-inputs.json").write_text(json.dumps(inputs))
            (folder / "firmware.bin").write_bytes(image.replace(b"mcoHold", b"nocHold"))
            with self.assertRaisesRegex(ValueError, "frame controls"):
                verify_build_dir(env_name(board, "secure"), folder)
            # An open image needs no record: a plain `pio run` can be verified.
            (folder / "mco-inputs.json").unlink()
            (folder / "firmware.bin").write_bytes(sample(PROFILES[board].release(False))
                                                  + b"mcoDates\0mcoOnce\0mcoHold\0mcoRefresh\0")
            self.assertFalse(verify_build_dir(env_name(board, "open"), folder)["directPower"])
        made = run_build("verify", "--env", env_name(board, "open"), "--build-dir", str(ROOT / "mco/no-such-dir"))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("firmware.bin", made.stderr)

    def test_an_update_build_carries_the_update_version_and_restores_package_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "package.json"
            original = b'{\n  "name": "wled",\n  "version": "17.0.0-devV5",\n  "x": 1\n}\n'
            package.write_bytes(original)
            with update_version(package):
                self.assertEqual(json.loads(package.read_text())["version"], UPDATE_VERSION)
                self.assertEqual(package.read_bytes(), original.replace(b"17.0.0-devV5", UPDATE_VERSION.encode()))
            self.assertEqual(package.read_bytes(), original)
            with self.assertRaises(RuntimeError):
                with update_version(package):
                    raise RuntimeError("the compile failed")
            self.assertEqual(package.read_bytes(), original)
            package.write_bytes(original.replace(b"17.0.0-devV5", b"18.0.0"))
            with self.assertRaisesRegex(ValueError, "version"):
                with update_version(package):
                    pass

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
    def test_ci_throwaway_keys_are_two_public_points(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "keys"
            made = subprocess.run(["bash", str(KEYS), str(out)], capture_output=True, text=True,
                                  env=dict(os.environ, TMPDIR=tmp))
            self.assertEqual(made.returncode, 0, made.stderr)
            self.assertEqual(sorted(p.name for p in out.iterdir()), ["main.txt", "spare.txt"])
            keys = update_keys([out / "main.txt", out / "spare.txt"])
            self.assertEqual(len(keys), 2)
            # Nothing but the two public files is left, and nothing secret was printed.
            self.assertEqual(sorted(str(p.relative_to(tmp)) for p in Path(tmp).rglob("*")),
                             ["keys", "keys/main.txt", "keys/spare.txt"])
            self.assertNotRegex(made.stdout + made.stderr, "BEGIN|PRIVATE")
            again = subprocess.run(["bash", str(KEYS), str(out)], capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0)  # never overwrites
        self.assertNotIn("PRIVATE " + "KEY", KEYS.read_text())

    def test_workflow_builds_the_listed_envs_without_secrets(self):
        workflow = (ROOT / ".github/workflows/mco.yaml").read_text()
        self.assertNotIn("PRIVATE " + "KEY", workflow)
        self.assertNotRegex(workflow, r"\$\{\{\s*secrets")
        self.assertIn("https://relay.invalid", workflow)
        self.assertIn("mco/build.py list", workflow)
        pull = re.search(r"PULL_REQUEST_ENVS: *(.+)", workflow).group(1).split()
        self.assertEqual(pull, [env_name(OCTA, "open"), env_name(OCTA, "secure"),
                                env_name("esp32dev_8M", "secure"), env_name("esp32s3dev_8MB_opi", "secure")])
        self.assertTrue(set(pull) <= set(envs()))
        # One cache per toolchain: the stock platform for open, pioarduino for the rest.
        self.assertIn('toolchain: (if endswith("_open") then "default" else "pioarduino" end)', workflow)
        self.assertIn("matrix.toolchain", workflow)
        for env, options in read_envs(INI.read_text()).items():
            self.assertEqual("platform_pioarduino" in options.get("platform", ""), not env.endswith("_open"), env)
        self.assertNotIn("restore-keys", workflow)
        self.assertNotIn("actions/cache@", workflow)
        self.assertIn("actions/cache/save@v4", workflow)
        self.assertIn("32768", workflow)
        self.assertIn("65536", workflow)
        # After a pioarduino build the device toolchain is installed, so its
        # mbedTLS version check must run there and must not skip.
        firmware = workflow[workflow.index("\n  firmware:\n"):]
        step = re.search(r"\n      - name: [^\n]*\n        if: matrix\.toolchain == 'pioarduino'\n"
                         r"        run: MCO_REQUIRE_PIO_MBEDTLS=1 python3 -B mco/test_mbedtls_version\.py\n",
                         firmware)
        self.assertIsNotNone(step)
        self.assertLess(firmware.index("python3 -B mco/build.py build"), step.start())


class WorkflowTests(unittest.TestCase):
    def test_no_other_workflow_acts_on_tags_or_reads_a_secret(self):
        # Only mco.yaml may run for an mco-* tag or name a secret. Upstream's
        # workflows were for upstream's own repository.
        folder = ROOT / ".github/workflows"
        others = sorted(path.name for path in folder.iterdir() if path.name != "mco.yaml")
        for name in others:
            text = (folder / name).read_text()
            self.assertNotIn("secrets.", text, name)
            self.assertFalse(triggers_on_tags(text), name)

    def test_tag_triggers_are_read_cautiously(self):
        cases = {
            "on:\n  push:\n    branches: ['mco/**']\n  pull_request:\n": False,
            "on:\n  push:\n    branches:\n      - '*'\n  pull_request:\n": False,
            "on:\n  pull_request:\n    paths:\n      - usermods/**\n": False,
            "on:\n  workflow_call:\n    inputs:\n      x:\n        type: boolean\n": False,
            "on:\n  schedule:\n    - cron: '0 2 * * *'\n  workflow_dispatch:\n": False,
            "on:\n  push:\n    tags:\n      - '*'\n": True,
            "on:\n  push:\n    branches: [a]\n    tags: ['mco-*']\n": True,
            "on:\n  push:\n    paths:\n      - usermods/**\n": True,
            "on:\n  push:\n": True,
            "on:\n  push:\n\n  pull_request:\n    branches: [a]\n": True,
            "on:\n  create:\n": True,
            "on:\n  release:\n    types: [published]\n": True,
            "on: push\n": True,
            "on: [pull_request, push]\n": True,
            "on: [pull_request, workflow_dispatch]\n": False,
            "name: x\njobs:\n": True,
        }
        for text, expected in cases.items():
            self.assertEqual(triggers_on_tags("name: x\n" + text + "jobs:\n  a:\n    runs-on: x\n"), expected, text)
        workflow = (ROOT / ".github/workflows/mco.yaml").read_text()
        self.assertTrue(triggers_on_tags(workflow))


class IniTests(unittest.TestCase):
    def test_platformio_ini_reads_the_profiles_once(self):
        config = (ROOT / "platformio.ini").read_text()
        block = re.search(r"(?m)^extra_configs *=\n((?:[ \t]+\S.*\n)+)", config).group(1).split()
        self.assertEqual(block, ["mco/platformio_mco.ini", "platformio_override.ini", "platformio_release.ini"])


if __name__ == "__main__":
    unittest.main()
