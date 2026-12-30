#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Assemble the files of a GitHub Release from the folders `build.py build --out` wrote.

  release.py --in DIR --out NEWDIR [--keys-dir mco/keys]

DIR holds one folder per env, named after the env (firmware.bin, manifest.json,
SHA256SUMS, and factory.bin where the build made one). NEWDIR gets, per env,
`<env><suffix>.firmware.bin`, `.factory.bin`, `.manifest.json` and `.SHA256SUMS`,
one SHA256SUMS over everything, and RELEASE-NOTES.md.

  -testkeys   a secure env while KEYS_DIR lacks main.txt and spare.txt: it was
              built with update keys made in the job. When both files exist,
              the manifest's update keys must be exactly those two, in order,
              or nothing is released.
  -norelay    a cloud or secure env whose manifest records the relay
              relay.invalid, the placeholder CI builds against. It is read from
              each build, never from a setting of the release job.

An env with under 32768 bytes of OTA headroom, or a `dropped` marker beside its
manifest, is listed in the notes and not uploaded. Nothing here reads a secret,
and the notes never print a relay origin.
"""
import argparse
import hashlib
import json
from pathlib import Path

MIN_HEADROOM = 32768
KEY_FILES = ("main.txt", "spare.txt")
FLAVOURS = ("open", "cloud", "secure")
PLACEHOLDER_RELAY = "relay.invalid"
TESTKEYS_NOTE = ("Files marked -testkeys were built with update keys made in the job and thrown away. "
                 "A box running one can never take a signed update. They are not for customers.")
NORELAY_NOTE = ("Files marked -norelay were built without a relay: the image connects to no relay "
                "and is not for customers.")
HARDWARE_NOTE = "Every hardware result is NOT TESTED; see mco/HARDWARE.md."


def release_keys(keys_dir):
    """[main, spare] from KEYS_DIR, or None while neither file exists. One alone is an error."""
    paths = [Path(keys_dir) / name for name in KEY_FILES]
    present = [path.is_file() for path in paths]
    if not any(present):
        return None
    if not all(present):
        missing = [name for name, here in zip(KEY_FILES, present) if not here]
        raise SystemExit(f"{keys_dir} holds only one update key; {', '.join(missing)} is missing.")
    return [path.read_text().strip() for path in paths]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_sums(path):
    sums = {}
    for line in path.read_text().splitlines():
        digest, _, name = line.partition("  ")
        if len(digest) != 64 or not name or name in sums:
            raise SystemExit(f"{path}: not a SHA256SUMS line: {line!r}")
        sums[name] = digest
    return sums


def check_env(folder):
    """Refuse an unsound folder. Returns (manifest, flavour, has_factory, dropped)."""
    env = folder.name
    flavour = env.rsplit("_", 1)[-1]
    if flavour not in FLAVOURS:
        raise SystemExit(f"{env}: the name ends in no flavour of {', '.join(FLAVOURS)}.")
    for name in ("firmware.bin", "manifest.json", "SHA256SUMS"):
        if not (folder / name).is_file():
            raise SystemExit(f"{env}: {name} is missing.")
    try:
        manifest = json.loads((folder / "manifest.json").read_text())
        inputs = manifest["inputs"]
        recorded = inputs["env"]
        manifest["imageSHA256"], manifest["imageBytes"], manifest["otaSlotBytes"]
    except (ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"{env}: manifest.json is not a build manifest ({error!r}).")
    if recorded != env:
        raise SystemExit(f"The folder {env} holds the manifest of {recorded}.")
    if inputs["flavour"] != flavour:
        raise SystemExit(f"{env}: the manifest records the flavour {inputs['flavour']!r}, the name says {flavour!r}.")
    image = folder / "firmware.bin"
    if sha256(image) != manifest["imageSHA256"] or image.stat().st_size != manifest["imageBytes"]:
        raise SystemExit(f"{env}: firmware.bin differs from its manifest.")
    sums = read_sums(folder / "SHA256SUMS")
    has_factory = (folder / "factory.bin").is_file()
    # A build's sums may also name manifest.json; every line it has is checked.
    expected = {"firmware.bin"} | ({"factory.bin"} if has_factory else set())
    if not expected <= set(sums) <= expected | {"manifest.json"}:
        raise SystemExit(f"{env}: SHA256SUMS names {sorted(sums)}, the folder holds {sorted(expected)} "
                         "(factory.bin must be in both or neither).")
    for name, digest in sums.items():
        if sha256(folder / name) != digest:
            raise SystemExit(f"{env}: {name} differs from SHA256SUMS.")
    return manifest, flavour, has_factory, (folder / "dropped").exists()


def assemble(src, out, *, keys_dir):
    src, out = Path(src), Path(out)
    real_keys = release_keys(keys_dir)
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} already holds files: choose a new folder.")
    folders = sorted(p for p in src.iterdir() if p.is_dir()) if src.is_dir() else []
    if not folders:
        raise SystemExit(f"{src} holds no env folder.")
    rows, dropped, uploads, marks = [], [], [], set()
    for folder in folders:
        manifest, flavour, has_factory, marked = check_env(folder)
        image, slot = manifest["imageBytes"], manifest["otaSlotBytes"]
        headroom = slot - image
        relay = manifest["inputs"].get("relay") or {}
        if flavour == "secure" and real_keys is not None and manifest["inputs"].get("updateKeys") != real_keys:
            raise SystemExit(f"{folder.name}: the update keys it was built with are not the ones in {keys_dir}.")
        suffix = ("-testkeys" if flavour == "secure" and real_keys is None else "") + \
                 ("-norelay" if flavour != "open" and relay.get("host") == PLACEHOLDER_RELAY else "")
        prefix = folder.name + suffix
        rows.append(f"| {prefix} | {image} | {slot} | {headroom} |")
        if marked or headroom < MIN_HEADROOM:
            dropped.append((prefix, headroom))
            continue
        marks.update(suffix.split("-")[1:])
        names = ["firmware.bin", "manifest.json"] + (["factory.bin"] if has_factory else [])
        sums = []
        for name in names:
            sums.append((f"{prefix}.{name}", folder / name))
        uploads.extend(sums)
        # Firmware, factory, then manifest: the signer trusts the manifest's fields.
        order = sorted(sums, key=lambda item: item[0].endswith(".manifest.json"))
        uploads.append((f"{prefix}.SHA256SUMS", "".join(f"{sha256(path)}  {asset}\n" for asset, path in order)))
    if not uploads:
        raise SystemExit("Every env was dropped for headroom: nothing to release.")

    lines = ["| file prefix | image bytes | slot bytes | headroom |", "|---|---:|---:|---:|", *rows, ""]
    if dropped:
        lines += ["## Dropped", "",
                  f"These envs have under {MIN_HEADROOM} bytes of OTA headroom and are not uploaded:", "",
                  *[f"- {name}: {room} bytes" for name, room in dropped], ""]
    if "testkeys" in marks:
        lines += [TESTKEYS_NOTE, ""]
    if "norelay" in marks:
        lines += [NORELAY_NOTE, ""]
    lines += [HARDWARE_NOTE, ""]

    out.mkdir(parents=True, exist_ok=True)
    for asset, source in uploads:
        if isinstance(source, str):
            (out / asset).write_text(source)
        else:
            (out / asset).write_bytes(source.read_bytes())
    (out / "RELEASE-NOTES.md").write_text("\n".join(lines))
    everything = sorted(p for p in out.iterdir())
    (out / "SHA256SUMS").write_text("".join(f"{sha256(p)}  {p.name}\n" for p in everything))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--in", dest="src", type=Path, required=True, help="folder of per-env build outputs")
    parser.add_argument("--out", type=Path, required=True, help="new folder for the release files")
    parser.add_argument("--keys-dir", type=Path, default=Path("mco/keys"),
                        help="where main.txt and spare.txt are; missing means -testkeys (default mco/keys)")
    args = parser.parse_args(argv)
    assemble(args.src, args.out, keys_dir=args.keys_dir)


if __name__ == "__main__":
    main()
