#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Build and verify MCO for WLED images from this tree. Never flashes a controller.

  build.py list
  build.py build --env E [--relay ORIGIN] [--security N] [--update-key FILE --update-key FILE]
                 [--for-update --installed-info F --installed-partitions F] [--rollback-from DIR]
                 [--stall-recovery] [--out DIR]
  build.py verify --env E --build-dir D [--installed-partitions F]

Envs are `mco_<board>_<flavour>` (mco/platformio_mco.ini). `open` is the frame
patches on the stock platform; `cloud` adds McoPower as one image for every box;
`secure` adds the lock to it. The relay is a build parameter with no default.
"""
import argparse
import configparser
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, fields as dataclass_fields, replace
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import ssl
import struct
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import Optional
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
INI = ROOT / "mco/platformio_mco.ini"
MCO_POWER = ROOT / "usermods/McoPower"
PRIVATE_HEADER = MCO_POWER / "McoPrivate.h"
# Let's Encrypt's public roots, letsencrypt.org/certificates. Most hosts use
# them, so a move to another server needs no new firmware.
RELAY_ROOTS = MCO_POWER / "relay-roots.pem"
# The upstream WLED commit this series starts from, as mco/BASE records it.
PIN = (ROOT / "mco/BASE").read_text().split()[0]
OCTA = "octa_v4"
FLAVOURS = ("open", "cloud", "secure")
INPUTS = "mco-inputs.json"
# package.json:3 and wled_metadata.cpp:5-11 at 54ad04bd. Keep the update
# version distinct from the original Octa electrical profile.
WLED_VERSION = "17.0.0-devV5"
UPDATE_VERSION = "17.0.0-devV5-mco"
# Upstream's own override files are git-ignored, so a clean tree can still hold
# one. Either would change a build without changing the commit it names.
PRIVATE_CONFIGS = ("platformio_override.ini", "platformio_release.ini")


@dataclass(frozen=True)
class Profile:
    upstream_release: str
    suffix: str
    flash_mb: int
    # The board name compiled into a secure image (MCO_BOARD) and written to
    # its manifest, which the offline signer copies into the release header a
    # box compares with its own (SignedUpdate.h). It is what the original
    # build tool compiled for each board and must not change with env names.
    box_board: str

    @property
    def cloud(self):
        # The TLS-capable toolchain exceeds WLED's 4 MB default OTA slot.
        return self.flash_mb >= 8

    @property
    def flavours(self):
        return FLAVOURS if self.cloud else ("open",)

    def release(self, power):
        if power and not self.cloud:
            raise ValueError("Cloud power does not fit this board's stock OTA slot. "
                             "Use frame-only or a compatible larger board.")
        return ("MCO_Frame_Cloud_" if power else "MCO_Frame_") + self.suffix


# platformio.ini:770-836,905-961 at 54ad04bd. Each generic env extends the exact
# upstream target, so it inherits its PSRAM, pins, usermods, libraries and
# partition scheme. The Octa carries the electrical profile of its build record.
PROFILES = {
    OCTA: Profile("MCO_Octa_V4", "V4", 16, "quinled_octa_v4_ucs7604"),
    "esp32dev": Profile("ESP32", "ESP32_4M", 4, "esp32dev"),
    "esp32dev_8M": Profile("ESP32_8M", "ESP32_8M", 8, "esp32dev_8M"),
    "esp32dev_16M": Profile("ESP32_16M", "ESP32_16M", 16, "esp32dev_16M"),
    "esp32s3dev_8MB_none": Profile("ESP32-S3_8MB_none", "S3_8M_none", 8, "esp32s3dev_8MB_none"),
    "esp32s3dev_8MB_opi": Profile("ESP32-S3_8MB_opi", "S3_8M_opi", 8, "esp32s3dev_8MB_opi"),
    "esp32s3dev_8MB_qspi": Profile("ESP32-S3_8MB_qspi", "S3_8M_qspi", 8, "esp32s3dev_8MB_qspi"),
    "esp32s3dev_16MB_opi": Profile("ESP32-S3_16MB_opi", "S3_16M_opi", 16, "esp32s3dev_16MB_opi"),
}


def env_name(board, flavour):
    return f"mco_{board}_{flavour}"


def envs():
    return [env_name(board, flavour) for board, profile in PROFILES.items() for flavour in profile.flavours]


def parse_env(env):
    """The (board, flavour) of one of our envs."""
    for board, profile in PROFILES.items():
        for flavour in profile.flavours:
            if env == env_name(board, flavour):
                return board, flavour
    raise ValueError(f"unknown env {env!r}. `build.py list` names every env.")


def read_envs(text):
    """Our envs' own options, as written in platformio_mco.ini (no `extends` or
    `${...}` resolved). Refuses a file that does not hold exactly the envs of
    PROFILES, each once and each naming the release verify_image expects."""
    config = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";",))
    config.optionxform = str
    try:
        config.read_string(text)
    except configparser.Error as error:
        raise ValueError(f"platformio_mco.ini: {error.message}") from None
    found = {name[len("env:"):]: dict(config[name]) for name in config.sections()
             if name.startswith("env:mco_")}
    if sorted(found) != sorted(envs()):
        raise ValueError("platformio_mco.ini and PROFILES name different envs: "
                         f"{sorted(set(found) ^ set(envs()))}")
    for env, options in found.items():
        board, flavour = parse_env(env)
        release = PROFILES[board].release(flavour != "open")
        names = re.findall(r'-D *WLED_RELEASE_NAME=\\"([^"\\]*)\\"', options.get("build_flags", ""))
        if names != [release]:
            raise ValueError(f"{env}: expected one release name {release}, found {names}.")
    return found


def shared_settings(origin):
    """One image for every box. It names a server and holds no credential."""
    addr = relay_address(origin)
    return dict(HOST=addr[0], PORT=addr[1])


def relay_address(origin):
    try:
        addr = urlsplit(origin)
        host, port = addr.hostname, addr.port
    except ValueError:
        raise ValueError("Invalid relay origin.") from None
    if (not host or port == 0 or len(host) > 128 or "." not in host
            or not re.search("[a-z]", host.split(".")[-1])
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in host.split("."))
            or origin != "https://" + host + (f":{port}" if port else "")):
        raise ValueError("Invalid relay origin.")
    return host, port or 443


def canonical_origin(origin):
    """One spelling for one server, as the signing and relay tools write it.
    Port 443 is the default, so it is left out."""
    host, port = relay_address(origin)
    return "https://" + host + ("" if port == 443 else f":{port}")


def private_settings(path):
    if ROOT in path.resolve().parents or path.stat().st_mode & 0o077:
        raise ValueError("Use a private device file outside the repository (mode 600).")
    fields = json.loads(path.read_text())
    if (not isinstance(fields, dict)
            or not all(isinstance(fields.get(k), str) for k in ("mac", "origin", "token"))):
        raise ValueError("Invalid device kit.")
    host, port = relay_address(fields["origin"])
    if (not re.fullmatch(r"[a-f0-9]{12}", fields["mac"])
            or fields["mac"] in ("000000000000", "ffffffffffff")
            or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", fields["token"])):
        raise ValueError("Invalid device kit.")
    return dict(HOST=host, PORT=port, MAC=fields["mac"],
                DEVICE_TOKEN=fields["token"])


@dataclass(frozen=True)
class Update:
    hardware_id: str
    release: str
    from_version: str
    from_build: Optional[str]
    build_id: str
    psram: int
    origin: Optional[str]
    prior_digest: Optional[str] = None


def for_update(board, info, device):
    """Bind an installer build to the saved controller and its prior build."""
    check_controller(board, info, device.get("MAC") if device else None)
    # wled_metadata.cpp:56-70,148-180 and json.cpp:707-713,881-889,926-933.
    # Apply the documented minimum even though the pinned descriptor is v1.
    version = info.get("ver")
    parts = (re.fullmatch(r"(\d{1,2})\.(\d{1,2})\.(\d{1,3})", version, re.ASCII)
             if isinstance(version, str) else None)
    minimum = (0, 15, 2 if board.startswith("esp32s3") else 3)
    if (version not in (WLED_VERSION, UPDATE_VERSION)
            and (not parts or not minimum <= tuple(map(int, parts.groups())) < (17, 0, 0))):
        raise ValueError("Unsupported source version. Do not downgrade or guess compatibility.")
    options = info.get("opt")
    if type(options) is not int or not 0 <= options <= 65535 or not options & 1:
        raise ValueError("This controller does not advertise firmware updates.")
    marker = info.get("mcoBuild")
    if (("mcoBuild" in info) != (version == UPDATE_VERSION)
            or ("mcoBuild" in info and
                (not isinstance(marker, str) or not re.fullmatch("[a-f0-9]{32}", marker)))
            or (("mcoFrame" in info or marker or "mcoPower" in info)
                and (type(info.get("mcoFrame")) is not int or info["mcoFrame"] not in (1, 2)))
            or ("mcoPower" in info
                and (type(info["mcoPower"]) is not int or info["mcoPower"] not in (0, 1, 2)))):
        raise ValueError("Unknown or incomplete installed extension status.")
    if "mcoLock" in info:
        raise ValueError("This box is locked. It takes only secure releases signed offline, never an ordinary update.")
    # Shared builds report mcoCloud and keep their credential in protected
    # storage. Per-board builds have it in the image. Neither reads the other's.
    shared = bool(device) and "DEVICE_TOKEN" not in device
    cloud = info.get("mcoCloud")
    if shared and "mcoPower" in info and not isinstance(cloud, dict):
        raise ValueError("This controller is registered with its own kit. A shared image would lose that "
                         "registration and its phones. Update it with --device, or start over with factory.bin over USB.")
    if shared and isinstance(cloud, dict) and cloud.get("on") is not False:
        if (cloud.get("host"), cloud.get("port")) != (device["HOST"], device["PORT"]):
            raise ValueError("This controller is registered with another server. This image would lose that registration "
                             "and its phones. Build with --relay for the server it uses.")
    if device and not shared and isinstance(cloud, dict) and cloud.get("on") is not False:
        raise ValueError("This controller is registered through a shared image. Update it with --relay.")
    if not device and ("mcoPower" in info or info["release"].startswith("MCO_Frame_Cloud_")):
        raise ValueError("Updating a cloud build needs the cloud flavour, with --relay for its server or its device kit.")
    origin = None
    if device:
        origin = "https://" + device["HOST"]
        if device["PORT"] != 443:
            origin += f":{device['PORT']}"
    return Update(info["mac"], info["release"], version, marker,
                  secrets.token_hex(16), info.get("psrSz", 0), origin)


def with_rollback(update, board, folder, device):
    """Require the installer's original device-bound, known-good export.

    The ESP partition API verifies and returns the *appended* image digest,
    distinct from the manifest's hash of the complete file including trailer.
    https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/storage/partition.html
    """
    if not update or not update.from_build or not board.startswith("esp32dev"):
        raise ValueError("Startup rollback requires a previous MCO update on a generic ESP32.")
    manifest = json.loads((folder / "manifest.json").read_bytes())
    image = (folder / "firmware.bin").read_bytes()
    expected = dict(board=PROFILES[board].box_board, hardwareId=update.hardware_id, release=update.release,
                    wledVersion=update.from_version, buildId=update.from_build,
                    psramMiB=update.psram, wledCommit=PIN, origin=update.origin,
                    imageSHA256=hashlib.sha256(image).hexdigest(), imageBytes=len(image))
    if (not isinstance(manifest, dict)
            or any(manifest.get(key) != value for key, value in expected.items())
            or manifest.get("installedLayoutCompared") is not True
            or manifest.get("controllerInfoCompared") is not True
            or manifest.get("directPower") is not bool(device)
            or (device and device.get("DEVICE_TOKEN", "").encode() not in image)
            or not 768 <= len(image) <= 0x300000
            or image[0] != 0xe9 or image[23] != 1
            or update.from_build.encode() + b"\0" not in image
            or b"mcoBuild\0" not in image
            or hashlib.sha256(image[:-32]).digest() != image[-32:]):
        raise ValueError("The previous image must match the installed update and its original kit.")
    return replace(update, prior_digest=image[-32:].hex())


def build_options(board, flavour, update=None, *, stall_recovery=False):
    """What one build adds to its env, as PlatformIO's environment variables.

    PLATFORMIO_BUILD_FLAGS and _UNFLAGS are appended to the env's own
    build_flags and build_unflags. An update keeps the installed release, so
    WLED's own OTA check accepts it (wled_metadata.cpp:148-166). The env's
    release is unflagged, and the installed one goes in build_src_flags: those
    reach wled00/, where the release is compiled in, and no unflag removes them.
    That matters when the installed release is the stock one that a generic env
    already unflags (the pattern of platformio.ini:546-547).
    """
    flags = []
    if stall_recovery:
        if not board.startswith("esp32dev"):
            raise ValueError("Stall recovery currently requires a generic ESP32 profile.")
        flags.append("-D MCO_STALL_RECOVERY=1")
    result = {}
    if update:
        # wled_metadata.cpp:5-11 compiles in WLED_VERSION where set_metadata.py's
        # middleware does not run; update_version() covers the toolchains where it does.
        flags += [f"-D WLED_VERSION={UPDATE_VERSION}", f'-D MCO_UPDATE_BUILD=\\"{update.build_id}\\"']
        if update.prior_digest:
            flags += [f'-D MCO_PRIOR_DIGEST=\\"{update.prior_digest}\\"',
                      f'-D MCO_TRIAL_DEVICE=\\"{update.hardware_id}\\"']
        configured = PROFILES[board].release(flavour != "open")
        if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,47}", update.release):
            raise ValueError("Invalid installed release name.")
        if update.release != configured:
            result["PLATFORMIO_BUILD_UNFLAGS"] = f'-D WLED_RELEASE_NAME=\\"{configured}\\"'
            result["PLATFORMIO_BUILD_SRC_FLAGS"] = f'-D WLED_RELEASE_NAME=\\"{update.release}\\"'
    if flags:
        result["PLATFORMIO_BUILD_FLAGS"] = "\n".join(flags)
    return result


@contextmanager
def update_version(package):
    """WLED's update version in package.json, for the length of one build.

    pio-scripts/set_metadata.py:79-106 compiles in package.json's version where
    its middleware runs. The file is restored byte for byte afterwards, also
    when the build fails; a build that never finishes leaves it changed, and
    the next build refuses the dirty tree."""
    original = package.read_bytes()
    current = f'"version": "{WLED_VERSION}"'.encode()
    if original.count(current) != 1:
        raise ValueError(f"package.json does not hold WLED's version {WLED_VERSION} exactly once.")
    package.write_bytes(original.replace(current, f'"version": "{UPDATE_VERSION}"'.encode()))
    try:
        yield
    finally:
        package.write_bytes(original)


def check_controller(board, info, expected_mac):
    # Optional, entirely offline /json/info preflight. json.cpp:707-713,
    # 853-860,881-889,926-933 and const.h:38-39 at 54ad04bd.
    profile = PROFILES[board]
    releases = {profile.upstream_release, profile.release(False)}
    if profile.cloud:
        releases.add(profile.release(True))
    if not isinstance(info, dict):
        raise ValueError("Use the controller's saved /json/info object.")
    mac = info.get("mac")
    if (info.get("brand") != "WLED" or not isinstance(mac, str)
            or not re.fullmatch(r"[a-f0-9]{12}", mac)
            or mac in ("000000000000", "ffffffffffff")
            or (expected_mac is not None and mac != expected_mac)):
        raise ValueError("Controller identity does not match the expected WLED device.")
    s3 = board.startswith("esp32s3")
    supported_arch = ("esp32-s3", "esp32s3") if s3 else ("esp32",)
    psram = info.get("psrSz", 0)
    # Older releases report free PSRAM bytes only. Without a total
    # (json.cpp:883-888), this cannot prove a no-PSRAM target.
    if "psram" in info and (not psram or type(info["psram"]) is not int
                            or type(psram) is not int or not 0 <= info["psram"] <= psram * 1048576):
        raise ValueError("The reported free PSRAM needs a matching total size.")
    if (not isinstance(info.get("release"), str) or info["release"] not in releases
            or str(info.get("arch")).lower() not in supported_arch
            or type(info.get("flash")) is not int or info["flash"] != profile.flash_mb
            or type(psram) is not int or not 0 <= psram <= 32
            or (board.endswith("_opi") and psram < 8)
            or (board.endswith("_qspi") and psram == 0)
            or (not board.endswith(("_opi", "_qspi")) and psram != 0)):
        raise ValueError("Controller release, chip, flash or PSRAM does not match this profile.")


def update_keys(paths):
    """The main and the spare firmware key, public halves only."""
    keys = [path.read_text().strip() for path in paths]
    if (len(keys) != 2 or keys[0] == keys[1]
            or not all(re.fullmatch(r"04[0-9a-f]{128}", key) for key in keys)):
        raise ValueError("Supply two different firmware-key.txt files, main then spare.")
    return keys


def write_private_header(dest, settings, ca, secure):
    """Write McoPrivate.h, McoPower's build inputs, and return the bytes the
    image must then contain: the relay host of a shared image, else the token."""
    values = dict(settings)
    pem = ca.read_text().strip()
    certificate = r"-----BEGIN CERTIFICATE-----[a-zA-Z0-9+/=\n\r]+-----END CERTIFICATE-----"
    shared = "DEVICE_TOKEN" not in values
    # A shared image must outlive one root. A private kit names exactly one.
    if not re.fullmatch(rf"{certificate}(?:\s+{certificate}){{0,{2 if shared else 0}}}", pem):
        raise ValueError("One CA certificate is required.")
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem)
    values["CA_PEM"] = pem + "\n"
    lines = ["#pragma once"]
    if shared:
        lines.append("#define MCO_SHARED 1")
    if secure:
        lines.append("#define MCO_SECURE 1")
        lines.append(f"#define MCO_BOARD {json.dumps(secure['board'])}")
        lines.append(f"#define MCO_SECURITY {secure['security']}u")
        points = ", ".join("{" + ",".join(f"0x{b:02x}" for b in bytes.fromhex(key)) + "}"
                           for key in secure["keys"])
        lines.append(f"#define MCO_UPDATE_KEYS {points}")
    for key, value in values.items():
        lines.append(f"#define MCO_{key} {json.dumps(value)}")
    # Replace the header of an earlier build in one step, private to its owner.
    with NamedTemporaryFile("w", dir=dest.parent, prefix=".McoPrivate.", delete=False) as out:
        try:
            os.fchmod(out.fileno(), 0o600)
            out.write("\n".join(lines) + "\n")
        except BaseException:
            os.unlink(out.name)
            raise
    os.replace(out.name, dest)
    return values["HOST" if shared else "DEVICE_TOKEN"].encode()


def verify_image(board, image, partitions, secret, installed=None, update=None,
                 *, stall_recovery=False, shared=False, secure=None):
    profile = PROFILES[board]
    power = secret is not None
    prior = update.prior_digest if update else None
    if ((b"mcoRollback\0" in image) != bool(prior) or
            (prior and (len(image) < 768 or image[23] != 1 or
                        hashlib.sha256(image[:-32]).digest() != image[-32:] or
                        prior.encode() + b"\0" not in image or
                        update.hardware_id.encode() + b"\0" not in image))):
        raise ValueError("Startup rollback policy differs from the compiled image.")
    if (b"mcoRecovery" in image) != stall_recovery:
        raise ValueError("Controller stall recovery setting does not match the image.")
    release = profile.release(power)
    if update:
        release = update.release
    s3 = board.startswith("esp32s3")
    # ESP image header, esptool/bin_image.py:244-253,721,1001-1015 and
    # targets/{esp32,esp32s3}.py:18. Verify what was built before export.
    if (len(image) < 24 or image[0] != 0xe9
            or int.from_bytes(image[12:14], "little") != (9 if s3 else 0)
            or 1 << (image[3] >> 4) != profile.flash_mb):
        raise ValueError("Firmware architecture or flash size mismatch.")
    # ESP-IDF esp_app_desc.h:20-35, esptool/cmds.py:3162-3172. The
    # descriptor starts after the 24-byte image and 8-byte segment headers.
    # McoPower binds saved timers to the embedded ELF hash at boot. Reject
    # an unusable image before it leaves the build.
    if power and (image[0x20:0x24] != struct.pack("<I", 0xABCD5432)
                  or len(image) < 0xD0 or not any(image[0xB0:0xD0])
                  or b"mcoTimers" not in image):
        raise ValueError("Missing timer support or firmware identity.")
    # wled_metadata.cpp:60-70 and wled_metadata.h:14-30 at 54ad04bd. Check the
    # release in the structured descriptor, not an arbitrary string match.
    tag = struct.pack("<II", 0x57535453, 1)
    descriptor = image.find(tag)
    if (descriptor < 0 or image[descriptor + 56:descriptor + 104] != release.encode().ljust(48, b"\0")
            or b"mcoFrame" not in image or b"mcoUtc" not in image
            or (b"mcoPower" in image) != power or (b"/v1/device/" in image) != power
            or (power and secret not in image)
            or (b"mcoCloud" in image) != (shared and not secure)
            or (b"mcoBox" in image) != bool(secure)
            # A locked box takes only encrypted sessions from the relay.
            or (b"X-MCO-Sealed" in image) != bool(secure)
            or (secure and b"X-MCO-Tunnel" in image)
            or (secure and f"mcoServer={secure['server']}\0".encode() not in image)
            or (secure and not all(bytes.fromhex(key) in image for key in secure["keys"]))):
        raise ValueError("Firmware release or capability check failed.")
    version = image[descriptor + 8:descriptor + 56].split(b"\0")[0].decode("ascii")
    if not re.fullmatch(r"[a-zA-Z0-9_.+-]{1,47}", version):
        raise ValueError("Invalid WLED firmware version in image.")
    # Compare both OTA entries AND the filesystem. A matching chip and
    # capacity do not imply the installed controller uses the same layout.
    # See tools/WLED_ESP32_{4MB_1MB_FS,8MB,16MB_9MB_FS}.csv and Arduino's
    # tools/gen_esp32part.py:591-618 for the binary record layout.
    slot, fs = {4: (0x180000, 0xf0000), 8: (0x200000, 0x3e0000),
                16: (0x300000, 0x9e0000)}[profile.flash_mb]
    layout = [(1, 2, 0x9000, 0x5000, b"nvs"), (1, 0, 0xe000, 0x2000, b"otadata"),
              (0, 16, 0x10000, slot, b"app0"), (0, 17, 0x10000 + slot, slot, b"app1"),
              (1, 0x82, 0x10000 + 2 * slot, fs, b"spiffs")]
    if profile.flash_mb > 4:
        layout.append((1, 3, profile.flash_mb * 1048576 - 0x10000, 0x10000, b"coredump"))
    expected = b"".join(struct.pack("<2sBBLL16sL", b"\xaa\x50", *row, 0) for row in layout)
    if (not partitions.startswith(expected + b"\xeb\xeb") or len(partitions) < len(expected) + 32
            or len(image) > slot):
        raise ValueError("Unexpected partition layout or image larger than an OTA slot.")
    if installed is not None and installed.rstrip(b"\xff") != partitions.rstrip(b"\xff"):
        raise ValueError("Installed partition table differs. Do not install this image.")
    manifest = {
        "board": profile.box_board, "release": release, "wledCommit": PIN, "wledVersion": version,
        "chip": "ESP32-S3" if s3 else "ESP32", "flashMB": profile.flash_mb,
        "profileFlashMode": "qio" if s3 else "dio", "directPower": power, "shared": shared,
        "stallRecovery": stall_recovery,
        "exactDates": b"mcoDates" in image and b"mcoOnce" in image,
        "frameControls": b"mcoHold" in image and b"mcoRefresh" in image,
        "psram": board.rsplit("_", 1)[1] if s3 else "none",
        "otaSlotBytes": slot, "imageBytes": len(image),
        "filesystemBytes": fs, "installedLayoutCompared": installed is not None,
        "imageSHA256": hashlib.sha256(image).hexdigest(),
    }
    if not secure and b"mcoBox" in image:
        raise ValueError("Unexpected locked-box code in an ordinary image.")
    if secure:
        manifest.update(secure=True, security=secure["security"], updateKeys=secure["keys"])
    if update:
        # ota_update.cpp:11,41,255,345-382 and wled_metadata.cpp:42-70,99-114.
        # Require WLED's release checksum and expected minimum version in
        # its initial metadata window. Leave room for multipart framing.
        checksum = 5381
        for byte in release.encode():
            checksum = (checksum * 33 + byte) & 0xffffffff
        trailer = struct.pack("<I3B", checksum, 0, 15, 2 if s3 else 3)
        if (installed is None or (update.origin is not None) != power
                or len(image) < 768 or not 1 <= image[1] <= 16
                or version != UPDATE_VERSION or not 256 <= descriptor <= 768 - 111
                or image[descriptor + 104:descriptor + 111] != trailer
                or len(image) + 4096 > slot or b"mcoBuild\0" not in image
                or update.build_id.encode() + b"\0" not in image):
            raise ValueError("Missing or incompatible application update metadata.")
        if prior:
            manifest["rollbackDigest"] = prior
        manifest.update(hardwareId=update.hardware_id, fromVersion=update.from_version,
                        fromBuild=update.from_build, buildId=update.build_id,
                        psramMiB=update.psram, origin=update.origin)
    return manifest


def check_tree(root):
    """Refuse a tree whose commit would not describe the build: any change but
    the generated McoPrivate.h, or one of upstream's private override files."""
    status = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all"],
                            capture_output=True, text=True)
    if status.returncode:
        raise ValueError(f"{root} is not a git checkout, so no commit describes this build.")
    header = PRIVATE_HEADER.relative_to(ROOT).as_posix()
    changes = [line for line in status.stdout.splitlines() if line[3:] != header]
    if changes:
        raise ValueError("Commit or remove these changes first, so the manifest's commit is the source:\n  "
                         + "\n  ".join(changes))
    present = [name for name in PRIVATE_CONFIGS if (root / name).exists()]
    if present:
        raise ValueError(f"Move {', '.join(present)} aside: it is read by every build and is not in the commit.")


def source_of(root):
    def git(*args):
        made = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
        return made.stdout.strip() if made.returncode == 0 else None
    return {"tag": git("describe", "--exact-match", "--tags", "HEAD"), "commit": git("rev-parse", "HEAD")}


def build_inputs(env, settings, ca, secure, update, *, stall_recovery=False):
    """The public McoPrivate.h values and build switches, for the manifest and
    for `verify`. A device kit's token is a credential and is never an input."""
    board, flavour = parse_env(env)
    ca_file = None
    if ca is not None:
        name = ca.resolve()
        name = name.relative_to(ROOT).as_posix() if ROOT in name.parents else name.name
        ca_file = {"file": name, "sha256": hashlib.sha256(ca.read_bytes()).hexdigest()}
    return {
        "env": env, "board": PROFILES[board].box_board, "flavour": flavour,
        "relay": {"host": settings["HOST"], "port": settings["PORT"]} if settings else None,
        "ca": ca_file,
        "security": secure["security"] if secure else None,
        "updateKeys": list(secure["keys"]) if secure else None,
        "stallRecovery": stall_recovery,
        "rollback": bool(update and update.prior_digest),
        "deviceKit": bool(settings) and "DEVICE_TOKEN" in settings,
        "update": {_camel(k): v for k, v in asdict(update).items()} if update else None,
    }


def _camel(name):
    head, *rest = name.split("_")
    return head + "".join(word.title() for word in rest)


def checked(board, image, partitions, secret, installed, update, inputs):
    """verify_image with the settings a build recorded, plus the frame features
    every MCO image carries."""
    relay = inputs["relay"]
    shared = bool(relay) and not inputs["deviceKit"]
    secure = None
    if inputs["flavour"] == "secure":
        secure = dict(board=PROFILES[board].box_board, security=inputs["security"], keys=inputs["updateKeys"],
                      server=f"{relay['host']}:{relay['port']}")
    manifest = verify_image(board, image, partitions, secret, installed, update,
                            stall_recovery=inputs["stallRecovery"], shared=shared, secure=secure)
    if not manifest["exactDates"] or not manifest["frameControls"]:
        raise ValueError("Built image lacks one-time dates or shared frame controls.")
    if shared:
        manifest["origin"] = canonical_origin(f"https://{relay['host']}:{relay['port']}")
    manifest["inputs"] = inputs
    return manifest


def read_installed(path):
    if path is None:
        return None
    with path.open("rb") as f:
        installed = f.read(4097)
    if len(installed) > 4096:
        raise ValueError("Supply the partition table only, up to one 4096-byte sector.")
    return installed


def verify_build_dir(env, folder, installed=None):
    """Verify a finished build directory against what `build` recorded in it.
    An open image needs no record, so a plain `pio run` can be verified too."""
    board, flavour = parse_env(env)
    record = folder / INPUTS
    if record.exists():
        inputs = json.loads(record.read_text())
        if inputs.get("env") != env:
            raise ValueError(f"{folder} was built for another env, {inputs.get('env')}.")
    elif flavour == "open":
        inputs = build_inputs(env, None, None, None, None)
    else:
        raise ValueError(f"{folder} has no {INPUTS}. Build {env} with build.py build.")
    if inputs["deviceKit"]:
        raise ValueError("A per-board build is verified only while build.py build makes it.")
    update = (Update(**{field.name: inputs["update"][_camel(field.name)] for field in dataclass_fields(Update)})
              if inputs["update"] else None)
    secret = inputs["relay"]["host"].encode() if inputs["relay"] else None
    image = (folder / "firmware.bin").read_bytes()
    partitions = (folder / "partitions.bin").read_bytes()
    return checked(board, image, partitions, secret, installed, update, inputs)


def report(env, manifest, installed):
    slot, size = manifest["otaSlotBytes"], manifest["imageBytes"]
    print(f"{env} · {size} of {slot} bytes per OTA slot, {slot - size} bytes headroom.")
    if installed is None:
        print("No installed partition table was supplied. Hardware compatibility is unverified.")


def pio():
    # PlatformIO's own installer puts it in ~/.platformio/penv; an earlier
    # PATH entry wins.
    path = os.environ.get("PATH", "") + os.pathsep + str(Path.home() / ".platformio/penv/bin")
    found = shutil.which("pio", path=path)
    if not found:
        raise SystemExit("PlatformIO (pio) is not installed: pip install -r requirements.txt")
    return found


PIO_SOURCE_SETTINGS = ("PLATFORMIO_BUILD_", "PLATFORMIO_SRC_", "PLATFORMIO_EXTRA_", "PLATFORMIO_LIB_DIR",
                       "PLATFORMIO_LIB_EXTRA_DIRS", "PLATFORMIO_INCLUDE_DIR", "PLATFORMIO_BOARDS_DIR",
                       "PLATFORMIO_WORKSPACE_DIR")


def pio_environment(caller, options):
    """The environment pio runs in: the caller's, without the PlatformIO
    settings that change what is compiled or where it is built, plus this
    build's own options. Only the tree and the recorded inputs make an image.
    Returns it with the sorted names that were dropped."""
    dropped = sorted(name for name in caller if name.startswith(PIO_SOURCE_SETTINGS))
    env = {name: value for name, value in caller.items() if name not in dropped}
    env.update(options)
    return env, dropped


def snapshot_outputs(folder):
    """Every file under folder, with its size and modification time."""
    if not folder.is_dir():
        return {}
    return {path: (path.stat().st_size, path.stat().st_mtime_ns) for path in folder.rglob("*") if path.is_file()}


def remove_new_outputs(before, folder):
    """Delete the files under folder that are new or changed since before."""
    if not folder.is_dir():
        return
    for path, stamp in snapshot_outputs(folder).items():
        if before.get(path) != stamp:
            path.unlink(missing_ok=True)


def _stop(signum, _frame):
    raise SystemExit(128 + signum)


def cmd_list(_args, _parser):
    for env in envs():
        print(env)


def cmd_verify(args, parser):
    try:
        installed = read_installed(args.installed_partitions)
        manifest = verify_build_dir(args.env, args.build_dir, installed)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    report(args.env, manifest, installed)
    print("Build directory verified. No device was flashed.")


def cmd_build(args, parser):
    try:
        board, flavour = parse_env(args.env)
    except ValueError as error:
        parser.error(str(error))
    secure_flavour = flavour == "secure"
    if secure_flavour and (args.for_update or args.rollback_from):
        parser.error("A secure image is a first install over USB, or a release signed offline. "
                     "It cannot replace ordinary firmware as an update.")
    if flavour == "open":
        for given, name in ((args.relay, "--relay"), (args.device, "--device"), (args.ca, "--ca")):
            if given:
                parser.error(f"{name} is for the cloud and secure flavours; {args.env} has no cloud.")
    if args.relay and args.device:
        parser.error("Choose --relay or a per-board --device kit, not both.")
    if flavour != "open" and not (args.relay or args.device):
        parser.error(f"{args.env} needs --relay ORIGIN, the relay it connects to. There is no default.")
    if secure_flavour and args.device:
        parser.error("A secure image is shared by every box: use --relay, not --device.")
    if bool(args.device) != bool(args.ca):
        parser.error("Supply --device and --ca together for a per-board build.")
    if not secure_flavour and (args.update_key or args.security is not None):
        parser.error("--update-key and --security are for the secure flavour only.")
    if args.rollback_from and not args.for_update:
        parser.error("--rollback-from requires --for-update.")
    if args.for_update and not (args.installed_info and args.installed_partitions and args.out):
        parser.error("--for-update requires --installed-info, --installed-partitions and --out.")
    if args.out and (args.out.exists() or ROOT in args.out.resolve().parents or args.out.resolve() == ROOT):
        parser.error("Choose a new private output folder outside the repository.")
    try:
        settings = (shared_settings(args.relay) if args.relay
                    else private_settings(args.device) if args.device else None)
        update = None
        if args.installed_info:
            info = json.loads(args.installed_info.read_bytes())
            if args.for_update:
                update = for_update(board, info, settings)
                if args.rollback_from:
                    update = with_rollback(update, board, args.rollback_from, settings)
            else:
                check_controller(board, info, settings.get("MAC") if settings else None)
        options = build_options(board, flavour, update, stall_recovery=args.stall_recovery)
        secure = None
        if secure_flavour:
            security = 1 if args.security is None else args.security
            if not 1 <= security < 2**32:
                raise ValueError("--security starts at 1.")
            host, port = relay_address(args.relay)
            secure = dict(board=PROFILES[board].box_board, security=security, keys=update_keys(args.update_key),
                          server=f"{host}:{port}")
        installed = read_installed(args.installed_partitions)
        read_envs(INI.read_text())
        check_tree(ROOT)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    ca = args.ca or (RELAY_ROOTS if settings else None)
    inputs = build_inputs(args.env, settings, ca, secure, update, stall_recovery=args.stall_recovery)
    source = source_of(ROOT)
    env, dropped = pio_environment(os.environ, options)
    if dropped:
        print(f"Not passed to PlatformIO, so they cannot change the image: {', '.join(dropped)}")
    # Everything this build writes is private to its owner, as the header is.
    os.umask(0o077)
    # A stop request runs the clean-up below, as an interrupt does.
    signal.signal(signal.SIGTERM, _stop)
    with TemporaryDirectory(prefix="mco-build-") as private:
        build = ROOT / ".pio/build" / args.env
        outputs = ROOT / "build_output"
        before = None
        if inputs["deviceKit"]:
            # A per-board image holds its controller's token. Its objects go to
            # a private build tree and cache, and the copies output_bins.py
            # makes in build_output/ are removed again below.
            env.update(PLATFORMIO_BUILD_DIR=str(Path(private) / "build"),
                       PLATFORMIO_BUILD_CACHE_DIR=str(Path(private) / "cache"))
            build = Path(private) / "build" / args.env
            before = snapshot_outputs(outputs)
        try:
            # A record left by an earlier build must never describe this one,
            # nor a header an earlier build left behind.
            (build / INPUTS).unlink(missing_ok=True)
            PRIVATE_HEADER.unlink(missing_ok=True)
            secret = write_private_header(PRIVATE_HEADER, settings, ca, secure) if settings else None
            with update_version(ROOT / "package.json") if update else nullcontext():
                subprocess.run([pio(), "run", "-e", args.env], cwd=ROOT, env=env, check=True)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        except subprocess.CalledProcessError as error:
            raise SystemExit(f"PlatformIO failed ({error.returncode}).") from None
        finally:
            if inputs["deviceKit"]:
                PRIVATE_HEADER.unlink(missing_ok=True)
                remove_new_outputs(before, outputs)
        try:
            image = (build / "firmware.bin").read_bytes()
            manifest = checked(board, image, (build / "partitions.bin").read_bytes(), secret,
                               installed, update, inputs)
        except (OSError, ValueError) as error:
            raise SystemExit(f"{args.env}: {error}") from None
        if not inputs["deviceKit"]:
            (build / INPUTS).write_text(json.dumps(inputs, indent=2) + "\n")
        manifest["controllerInfoCompared"] = bool(args.installed_info)
        manifest["source"] = source
        if args.out:
            write_out(args.out, build, image, manifest, shared=bool(settings) and not inputs["deviceKit"],
                      first_install=update is None)
    report(args.env, manifest, installed)
    print("Image verified. No device was flashed.")


def write_out(out, build, image, manifest, *, shared, first_install):
    out.mkdir(mode=0o700)
    (out / "firmware.bin").write_bytes(image)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    sums = manifest["imageSHA256"] + "  firmware.bin\n"
    # The first install over USB: bootloader, layout and app in one file. It
    # has nothing about a particular box, so it suits any number of them. Only
    # shared builds may produce it.
    factory = build / "firmware.factory.bin"
    if shared and first_install and factory.exists():
        whole = factory.read_bytes()
        if whole[0x10000:0x10000 + len(image)] != image:
            raise SystemExit("The first-install file does not match the verified image.")
        (out / "factory.bin").write_bytes(whole)
        sums += hashlib.sha256(whole).hexdigest() + "  factory.bin\n"
    (out / "SHA256SUMS").write_text(sums)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)

    listing = commands.add_parser("list", help="print every env, one per line")
    listing.set_defaults(run=cmd_list)

    build = commands.add_parser("build", help="compile one env from this tree and verify the image")
    build.add_argument("--env", required=True, help="mco_<board>_<flavour>; see `list`")
    build.add_argument("--relay", metavar="HTTPS_ORIGIN",
                       help="cloud and secure: the relay every box of this image connects to. No default")
    build.add_argument("--security", type=int, metavar="N",
                       help="secure: boxes refuse a lower number (default 1). Raise it when a release fixes a "
                            "security problem")
    build.add_argument("--update-key", type=Path, action="append", default=[], metavar="FIRMWARE_KEY_TXT",
                       help="secure, twice: the main and the spare public firmware key")
    build.add_argument("--device", type=Path, help="cloud: a per-board device.json instead of --relay")
    build.add_argument("--ca", type=Path, help="with --device: the one public root CA PEM of its relay")
    build.add_argument("--for-update", action="store_true",
                       help="build an application update for one previously inspected controller")
    build.add_argument("--installed-info", type=Path,
                       help="check a saved /json/info snapshot against the target")
    build.add_argument("--installed-partitions", type=Path,
                       help="compare an existing offline partitions.bin before export")
    build.add_argument("--rollback-from", type=Path,
                       help="opt in to startup crash rollback using the previous MCO build directory")
    build.add_argument("--stall-recovery", action="store_true",
                       help="opt in to a bounded software restart after a prolonged main-loop stall on generic ESP32")
    build.add_argument("--out", type=Path, help="new private directory outside the checkout, omit to compile only")
    build.set_defaults(run=cmd_build)

    verify = commands.add_parser("verify", help="verify a finished build directory")
    verify.add_argument("--env", required=True)
    verify.add_argument("--build-dir", type=Path, required=True, help="usually .pio/build/<env>")
    verify.add_argument("--installed-partitions", type=Path,
                        help="compare an existing offline partitions.bin")
    verify.set_defaults(run=cmd_verify)

    args = parser.parse_args(argv)
    args.run(args, commands.choices[args.command])


if __name__ == "__main__":
    main()
