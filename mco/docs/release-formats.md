# Release formats of locked firmware

This is the maintained text of the decision that source comments in this tree
cite as "ADR 0027". It covers the update files a locked (`secure`) box takes,
at `mco-1.0.0-rc.1`. The `open` and `cloud` flavours take ordinary WLED
updates and use neither format. Why a box takes only signed firmware is in
[locked boxes](locked-boxes.md), point 5.

Paths are from the repository root; a bare file name is under
`usermods/McoPower/`. Nothing here was tried on a real board: every hardware
result is NOT TESTED until [`mco/HARDWARE.md`](../HARDWARE.md) records it.

## The format this tree takes: `MCOBOX2`

A release file is a 212-byte header, then the image (`SignedUpdate.h:3-12`,
`:22`). Numbers are big-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | `MCOBOX2\n` |
| 8 | 32 | Board name, zero padded |
| 40 | 4 | Security version, u32 |
| 44 | 32 | Readable version, zero padded |
| 76 | 4 | Image size, u32 |
| 80 | 32 | SHA-256 of the image |
| 112 | 1 | Signing key: 0 main, 1 spare. Then three zero bytes |
| 116 | 32 | SHA-256 of the server, as `host:port` |
| 148 | 64 | ECDSA P-256 signature over the 148 bytes before it, `r` then `s` |

The header is made and signed offline, with one of the two release keys,
outside this repository. `mco/vectors/mcobox2_vectors.json` pins its bytes.

The box reviews a header in this order, and writes nothing while it does
(`SignedUpdate.h:73-92`):

1. Size 212, the magic, a key byte of 0 or 1 and three zero bytes, else
   `Damaged`.
2. The signature, with the key the key byte names, else `NotOurs`. Nothing
   else in the header is read before this passes.
3. The two text fields: visible ASCII without spaces, 1 to 31 characters,
   then zeros, else `Damaged`.
4. The board name, against the one compiled in (`OtherBoard`).
5. The security version, against the box's floor (`Older`).
6. The server, only while away control is on (`OtherServer`). A box with
   away control off takes a release for any server.
7. The image size: 1 KiB to 3 MiB, and within the OTA slot (`TooLarge`).

`release-check` answers these as 200 `Good`, 400 `Damaged`, 406 `NotOurs`,
412 `OtherBoard`, 426 `Older`, 421 `OtherServer` and 413 for anything else
(`SecureBox.h:245-255`). Only an owner at home may ask (`SecureBox.h:367`).

The image itself is taken only from the phone whose header was approved,
within 2 minutes, at exactly the size the header promised
(`SignedUpdate.h:61`, `:94-96`). Its SHA-256 must match the header before the box marks
it bootable (`SignedUpdate.h:110-112`). A cut or refused upload leaves the running image, and the lights
as they were (`UpdatePause.h`).

## What the box reports

`/json/info` carries `mcoRelease: 2`, the format the box takes, and
`mcoImage`, the digest of the image it runs (`McoPower.cpp:777-778`;
`SignedUpdate.h:20-22`). An app reads the format before it sends a file and
asks again after every restart: it never remembers it, because a rollback can
change it.

## Security versions and the floor

- A secure build takes `--security N`, default 1 (`mco/build.py:721-723`).
  Raise it only when a release fixes a security problem.
- A box keeps a floor: the highest security version that has proven healthy
  on it, 10 minutes up with one completed session (`SecurityFloor.h:23`,
  `:69-88`). It never lowers it. A release below the floor is `Older`.
- If WLED's boot-loop handling starts an older image after that, the older
  image sees it is below the floor and runs in update-needed mode: lights on,
  and only `release-check`, the update, `phones` and `leave` served
  (`SecureBox.h:313-323`; `BoxLock.h:333-339`).

## Earlier formats

Early locked test builds on the original development branch took `MCOBOX1`,
which named no server, and some took `MCOBOX2` without reporting
`mcoRelease`. **No image built from this tree takes `MCOBOX1`**, and every
secure image reports `mcoRelease: 2` (`SignedUpdate.h:20-21`). No box of the
early kinds is known: those builds were tests, signed with throwaway keys and
never flashed, as checked when the format changed.

So an app that finds a box with no `mcoRelease`:

- treats the format as **unknown**, never as the oldest one;
- sends only the 212-byte header (`release-check`) and lets the box decide;
  a box that cannot read it answers 400, and the app stops;
- uploads the image only after the box accepted the header, so a wrong guess
  never installs anything.

If an early `MCOBOX1` box ever turns up, it needs a one-off bridge release in
its own format, signed with the key it trusts, for the server it already uses,
kept with that box's record and never published. A box that can be opened has
a second way: a first install over USB ([README](../README.md#first-install))
and pairing again with its label.

## What stays on the box

| | An update | A first install over USB, with `erase_flash` |
| --- | --- | --- |
| Box key and label | Stay | A new key is made, so the box needs a new label |
| Approved phones | Stay | Gone. Pair again |
| Registration with the server | Stays, for the same server | The relay's old record must be cleared before the box can register again |
| Lights, zones, schedules | Stay | Restore from the app's copy |
| Security floor | Stays | Gone with the rest of NVS |

An update writes one OTA slot and touches no saved data. NOT TESTED on a
board.

## Going back

- **By itself.** A new image that keeps crashing is replaced by the one in the
  other slot by WLED's boot-loop handling. No release file is involved. Once a
  secure image has proven healthy, that slot holds a secure MCO image or
  nothing (`OtherSlot.h:37-40`), and the floor keeps the older image in
  update-needed mode.
- **By file.** An older `MCOBOX2` release installs only if its security
  version is not below the floor and, while away control is on, its server is
  the same.

## The next format

Change the number in the magic whenever the signed part changes. Ship one
release in the old format that understands the new one before the first file
in the new format. Once boxes are in customers' hands that order is not
optional.
