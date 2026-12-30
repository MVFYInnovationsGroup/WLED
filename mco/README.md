# MCO for WLED

MCO for WLED is a public fork of [WLED](https://github.com/wled/WLED). It adds
a locked, encrypted control channel with signed updates (the McoPower usermod)
and a set of frame patches: synchronized frames, one-time dates, resume after
an outage, stall recovery and startup rollback. Everything else is upstream
WLED. The base commit is in `mco/BASE`.

Each upstream base has its own series branch, `mco/<base>`, which is never
rewritten. Releases are tags named `mco-<major>.<minor>.<patch>`.

## Licence

The whole tree, McoPower included, is EUPL-1.2 (`LICENSE`, as in upstream).
Every file we add carries `SPDX-License-Identifier: EUPL-1.2`.

## Building

The board profiles are the envs of `mco/platformio_mco.ini`, named
`mco_<board>_<flavour>`; `python3 mco/build.py list` prints them all.

- `open`: the frame patches on the board's stock platform. No cloud.
- `cloud`: adds McoPower, one image for every box of the board, with no
  credential inside.
- `secure`: the cloud image plus the lock: approved phones only and signed
  updates.

Cloud and secure need 8 MB of flash or more, so the 4 MB `esp32dev` is open
only. Build with PlatformIO (`pip install -r requirements.txt`) and Node.js,
which builds the web UI:

```
python3 mco/build.py build --env mco_esp32dev_8M_open
python3 mco/build.py build --env mco_esp32dev_8M_cloud --relay https://relay.example.test
python3 mco/build.py build --env mco_esp32dev_8M_secure --relay https://relay.example.test \
    --update-key main.txt --update-key spare.txt --out <new folder outside the tree>
python3 mco/build.py verify --env mco_esp32dev_8M_open --build-dir .pio/build/mco_esp32dev_8M_open
```

The relay origin is a build parameter and has no default: an open build has no
cloud connection, and a cloud or secure build without `--relay` is refused.
`build.py` writes the relay, its CA roots (`usermods/McoPower/relay-roots.pem`)
and, for secure, the board, security version and public update keys into
`usermods/McoPower/McoPrivate.h`, which is git-ignored. It refuses a tree with
uncommitted changes, so the manifest's commit is the image's source, and it
checks every image before it leaves the build: chip, flash size, partition
table, that it fits its OTA slot, and the capabilities its flavour must and
must not have. It prints the headroom left in the slot; CI fails an image
with less than 32 KiB of it and warns under 64 KiB.
`--out` writes `firmware.bin`, `manifest.json`, `SHA256SUMS` and, for a shared
first install, `factory.bin`. `SHA256SUMS` lists each of the others. No device
is ever flashed.

No image carries a credential, and no build path puts one in. Each board makes
its own credential when it is first registered and keeps it in its own
protected storage (NVS). `McoPrivate.h` holds only the public values above,
and `build.py` refuses an image that names a device token.

## First install

A box gets its first MCO image over USB, never through WLED's own update page.
Erase the whole flash first, then write `factory.bin` from offset 0:

```
esptool.py erase_flash
esptool.py write_flash 0x0 factory.bin
```

`factory.bin` holds the bootloader, the partition table and the first OTA slot.
It leaves the second slot as it was, and WLED's boot-loop handling starts that
slot when the running image keeps crashing. A box that had stock WLED, or had
taken an update through WLED's page, can hold an unlocked image there. A secure
image erases the second slot once it has proven healthy (10 minutes of uptime
and one completed session) unless it holds a secure MCO image
(`usermods/McoPower/OtherSlot.h`), but until then a crash loop could start
whatever that slot holds. `erase_flash` leaves nothing there to start.

## Checking a release against its tag

Each release's `manifest.json` names the source tag and commit and every build
input: the `McoPrivate.h` values (relay host and port, CA roots, board,
security version and public update keys). To check a release, check out the
tag, rebuild with those inputs and compare the result with the release's
`SHA256SUMS`. Byte-identical output is a goal, not a promise: WLED stamps build
metadata into the image.

## Hardware

Every hardware claim is listed in `mco/HARDWARE.md` and is NOT TESTED until it
has been measured on a board.

## Design notes

- [Installing and updating](docs/updates.md): the board profiles, what a
  first install erases, and how each flavour takes its next image.
- [Locked boxes](docs/locked-boxes.md): only approved phones and only our
  firmware, for the `secure` flavour.
- [Release formats](docs/release-formats.md): the `MCOBOX2` file a locked box
  takes, the security floor, and the rule for the next format.

Source comments that cite "ADR 0026" and "ADR 0027" mean the decisions these
notes now carry: locked boxes and release formats.

## Reporting a security problem

Use GitHub's private vulnerability reporting on this repository (Security tab,
Report a vulnerability). Please do not open a public issue for a vulnerability.

## Checks

`bash mco/hygiene.sh messages` and `bash mco/hygiene.sh tree` are the repository
hygiene checks that CI runs (`.github/workflows/mco.yaml`, job `hygiene`).
