# Installing and updating MCO for WLED

How a controller gets an MCO for WLED image, and how each flavour takes the
next one, at `mco-1.0.0-rc.1`. How to build is in the
[README](../README.md#building); this page is what to check before an image
reaches a board. Paths are from the repository root.

**Hardware:** every result here is NOT TESTED until
[`mco/HARDWARE.md`](../HARDWARE.md) records a measurement. A build that
passes its checks says nothing about a physical board's wiring, bootloader,
heap or recovery. Try each step on a spare, recoverable board first.

## Match the installed hardware

Use the exact board profile and flash layout in the installer's records. A
board with enough flash can still have another bootloader, partition table,
pinout or PSRAM interface. Keep an independent copy of the original firmware,
`cfg.json`, `presets.json` and the partition table before a trial.

| Board in the env name | Hardware | OTA slot | Flavours |
| --- | --- | --- | --- |
| `octa_v4` | QuinLED Dig-Octa v4 reference board, 16 MiB | 3 MiB | open, cloud, secure |
| `esp32dev` | Classic ESP32, DIO, 4 MiB | 1.5 MiB | open only |
| `esp32dev_8M` | Classic ESP32, DIO, 8 MiB | 2 MiB | open, cloud, secure |
| `esp32dev_16M` | Classic ESP32, DIO, 16 MiB | 3 MiB | open, cloud, secure |
| `esp32s3dev_8MB_none` | ESP32-S3, QIO, 8 MiB, no PSRAM | 2 MiB | open, cloud, secure |
| `esp32s3dev_8MB_qspi` | ESP32-S3, QIO, 8 MiB, QSPI PSRAM | 2 MiB | open, cloud, secure |
| `esp32s3dev_8MB_opi` | ESP32-S3, QIO, 8 MiB, OPI PSRAM | 2 MiB | open, cloud, secure |
| `esp32s3dev_16MB_opi` | ESP32-S3, QIO, 16 MiB, OPI PSRAM | 3 MiB | open, cloud, secure |

The profiles are `PROFILES` in `mco/build.py:87-95`, the slots
`mco/build.py:454-455`, and the 22 envs `mco/platformio_mco.ini`. Cloud and
secure need 8 MiB, because the TLS toolchain does not fit the 4 MiB slot
(`mco/build.py:70-80`). The generic profiles are for standard Wi-Fi boards.
Ethernet controllers, manufacturer builds with custom pins, other flash modes
and other chips are separate ports. The Gledopto GL-C-619WL, for example,
matches none of these profiles: its Ethernet, relay and output configuration
cannot be read from a flash size, so do not substitute the generic ESP32 or
the Octa profile for it. The tool never resizes a file system or
repartitions a board to make an image fit.

## First install

Over USB only, never through WLED's own update page: `erase_flash`, then
`factory.bin` at offset 0 ([README](../README.md#first-install)). A build made with
`--out` for a shared first install has a `factory.bin`. A first
install erases what the board kept in NVS: its credential, a locked box's key
and phone list, and its timers.

Moving to or from `secure` is always a first install. `build.py` refuses an
update build for the secure flavour, and refuses to build an ordinary update
for a board that reports `mcoLock` (`mco/build.py:692-694`, `:205-206`): the
lock needs a label, a power cycle and an owner.

## Updating an `open` or `cloud` board

These take an ordinary WLED application update. Build one for the exact board
it is for:

```
python3 mco/build.py build --env mco_esp32dev_8M_cloud --relay https://relay.example.test \
    --for-update --installed-info info.json --installed-partitions partitions.bin \
    --out <new folder outside the tree>
```

- `--installed-info` is the board's saved `/json/info`, `--installed-partitions`
  a verified copy of its partition table. Both are required with
  `--for-update`, and so is `--out` (`mco/build.py:703-704`).
- The build refuses a board whose chip, flash, PSRAM or release do not match
  the profile; a source version outside 0.15.3 (0.15.2 on S3) to before
  17.0.0, other than `17.0.0-devV5` and `17.0.0-devV5-mco`; a board that does
  not advertise updates; and an unknown extension status (`mco/build.py:180-204`).
- **A cloud board stays with its server.** The build refuses an image for
  another relay than the one the board uses, and a cloud board needs the
  cloud flavour: an open image would drop it (`mco/build.py:211-219`). A board
  that still reports a cloud registration of its own older kind cannot take
  the shared image as an update; start over with `factory.bin` over USB.
- An update keeps the board's installed release name and reports version
  `17.0.0-devV5-mco` with a fresh build id, because WLED refuses an update
  whose release name differs (`mco/build.py:44-48`; `wled00/wled_metadata.cpp:145`). Matching names do not guarantee acceptance.
- WLED receives the application over plain local HTTP. Use a trusted network.
  An app that uploads it should save `cfg.json` and `presets.json` first,
  upload once, never retry by itself, and check the result.

### Startup rollback (optional, generic ESP32 only)

`--rollback-from <previous build folder>` adds a one-time startup check to an
update for `esp32dev`, `esp32dev_8M` or `esp32dev_16M`, from a previous MCO
update for the same board (`mco/build.py:229-237`). The image pins the
previous application's digest.

- If the new application starts but crashes twice during the trial, the board
  returns to that exact previous image, after checking it. No phone, relay or
  network time is needed (`wled00/mco_rollback.h`).
- The trial ends after at least 20 seconds and 20 passes through the main loop
  (`wled00/mco_rollback.h:151`). It checks startup only, not Wi-Fi, timers,
  settings or the lights. A brownout ends the sequence
  (`wled00/mco_rollback.h:91-99`).
- The board reports `mcoRollback` as `trial`, `passed`, `inactive` or
  `unavailable`.
- It cannot help an image that never reaches its startup code, and it does
  not replace a recovery cable or the original files.

### Stall recovery (optional, generic ESP32 only)

`--stall-recovery` adds a guard that restarts the board in software when its
main loop stops for two minutes, once it has run a minute of healthy loops.
A lock then prevents another such restart until 15 minutes of healthy running
or a power cycle (`wled00/mco_stall.h:120-133`; `mco/build.py:270-273`). It
pauses around uploads, file operations and intentional restarts. A restart can
change the lights, so review the startup preset. It does not reset an external
power supply.

## Updating a `secure` box

A locked box takes only an `MCOBOX2` release signed offline, over its
encrypted channel, from an owner at home. WLED's own update pages are refused
on it. See [release formats](release-formats.md) for the file and the checks,
and [locked boxes](locked-boxes.md) for the security floor and the other OTA
slot.

## Image size

`build.py` prints the headroom an image leaves in its OTA slot. CI fails an
image with less than 32 KiB and warns under 64 KiB
([README](../README.md#building)); `mco/release.py` leaves such an env out of
a release (`MIN_HEADROOM`). Static RAM from the linker says nothing about the
heap at run time, under TLS or with long playlists: measure that on a board.
