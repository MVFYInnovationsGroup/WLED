# Locked boxes: only approved phones, only our firmware

This is the maintained text of the decision that source comments in this tree
cite as "ADR 0026" (for example `usermods/McoPower/BoxLock.h:3`,
`SecureBox.h:3`, `Roster.h:3`). It describes the `secure` flavour at
`mco-1.0.0-rc.1`. The `open` and `cloud` flavours have no lock
([README](../README.md#building)). How a release file is checked is in
[release formats](release-formats.md).

Paths below are from the repository root; a bare file name is under
`usermods/McoPower/`. WLED lines are at the base commit in `mco/BASE`.

**Hardware:** every claim here is NOT TESTED on a board until
[`mco/HARDWARE.md`](../HARDWARE.md) records a measurement. Host tests and
builds say nothing about silicon.

## Why

Stock WLED trusts its network:

1. Any device on the home Wi-Fi can change the lights, the settings and the
   wiring, and can upload firmware while no PIN is set
   (`wled00/wled_server.cpp:543` in stock WLED at `mco/BASE`). The PIN is four digits sent in the clear
   and does not cover lighting commands.
2. A relay that carries the box's traffic could read it and send commands.
3. The box runs any firmware it is given.

A locked box answers only phones on its own list, over an encrypted channel,
and takes only firmware signed with one of two keys built into the image.

## 1. The box has an identity, and its label proves it

- The box makes an X25519 key pair the first time it starts and keeps it in
  its own storage (NVS, key `key`). The private half never leaves it
  (`BoxLock.h:319-323`, `:343-347`).
- Until the box has an owner, its info shows the public key as `mcoKey`, to
  its own setup network and to itself only, so a label can be printed
  (`McoPower.cpp:772-775`).
- The label carries the board id, that public key and a signature over both.
  It holds no secret: a photo of it gives nobody access. It lets a phone check
  that it is talking to that exact box (`Claim.h`).

## 2. The box keeps the list of approved phones

- Each phone has its own key pair. The box keeps up to 12 public keys, each
  an owner or a member (`Roster.h:13`). Invitations stop at 11 phones, so a
  recovery always has a place (`Roster.h:15`).
- **First owner.** On the home network the phone sends `arm`, then the
  person switches the box off and on. Only a real power-on counts
  (`ESP_RST_POWERON`), not a crash or a restart command. The arm lapses
  5 minutes after it is made, and the claim window lasts 2 minutes after the
  start (`Roster.h:61`). Only the armed phone may claim in it.
- **Arm rules.** While another phone's arm is open, or a claim window or a
  handover runs, `arm` answers 409 and the open arm opens nothing either, so
  nobody gets a box by someone else's power cycle. One arm per phone per
  30 s, and at most 12 arm writes per start, bound the flash a stranger can
  wear out (`Roster.h:270-303`).
- **More phones.** An owner opens one invitation, from anywhere. It lasts
  15 minutes, in memory only (`Roster.h:369`). The new phone joins with the
  invitation's secret as the Noise PSK, and only on the home network: an
  invited session through the relay gets 403 (`SecureBox.h:496`).
- **Lost phone.** Another owner removes it, and the box refuses it at once:
  access is looked up again for every request (`SecureBox.h:505-506`). A box
  always keeps an owner (`LastOwner`, 409).
- **Recovery, with no owner at hand.** Arm, then three short power-ons in a
  row, each cut before 30 s of uptime, then a real power-on: only then does
  the claim window open on an owned box. Two short ones and a long one (a
  storm, then the power back) open nothing (`Roster.h:209-216`;
  `PowerCount.h:24-25`). The new owner joins beside everyone as a pending
  owner for 30 minutes, with a member's rights, and any owner still at hand
  may remove it. When the handover ends it is the only phone, and away
  control and other apps turn off (`Roster.h:164`, `:229-253`;
  `SecureBox.h:291-296`).

The relay cannot add a phone to a box.

## 3. One encrypted channel, at home and away

- Phone and box use Noise revision 34: `Noise_IK_25519_AESGCM_SHA256`, and
  `Noise_IKpsk2_25519_AESGCM_SHA256` for an invitation (`Noise.h:147-148`).
  Both pass the published vectors (`mco/vectors/noise_vectors.json`,
  `mco/test/noise_test.cpp`). AES-GCM, because the ESP32's prebuilt
  libraries carry it and leave ChaCha20-Poly1305 out.
- Every session has fresh keys. A recorded session cannot be replayed, or
  read later with a stolen phone key.
- At home the channel is TCP port 5380, served by its own worker
  (`SecureServer.h:21`). It holds 4 connections; a phone on the list is never
  pushed out by a stranger (`SecureServer.h:31`). A connection that may have
  come over WLED's setup network is closed before its handshake.
- Away, the relay carries the same sealed sessions, up to 17,408 bytes each,
  and cannot read them (`RemoteBox.h:13`).
- **Who the relay lets through.** The box gives each approved phone its own
  relay pass, an HMAC over the phone's key (`SecureBox.h:36-46`), and sends
  the relay only the passes' fingerprints, again after every change
  (`RemoteBox.h:44`). A removed phone is refused by both. A stolen pass or a
  dishonest relay still meets the box's own check.
- **Home only:** `arm`, `claim`, `release`, `release-check` and the update,
  turning away control on or off (`cloud` with a body) and other apps
  (`apps`) (`SecureBox.h:300`, `:334-376`). An owner at home reaches any
  WLED path except `/update…`; everyone else, and an owner away, only the
  tunnel's list, and only an owner may post `/json/cfg`
  (`SecureBox.h:511-518`; `Tunnel.h`).
- **What a dishonest relay can still do:** see the board id, the phone's IP
  address and the time and size of messages, drop messages, hold one back
  until the session times out (90 s idle, `RemoteBox.h:143`), or cut the
  connection. It cannot read, change, repeat or invent one.

## 4. Everything else on the home network is closed

One guard runs before every WLED web handler (`BoxLock.h:405-409`;
`BoxRules.h:59-70`):

| Way in | On a locked box |
| --- | --- |
| WLED's web pages, JSON API, `/ws`, file editor and upload | Refused (403), except to the box itself over loopback, the short discovery reply, and the app paths while other apps are allowed |
| `/update…` (firmware and bootloader upload) | Refused always (`BoxRules.h:42-50`). Updates use the channel |
| WLED's HTTP API (`/win`, and `win` commands over UDP and MQTT) | Refused always: its commands include a restart (`BoxRules.h:29-31`, `:118-122`) |
| Arduino OTA and serial commands | Off (`BoxRules.h:86-88`) |
| UDP sync, E1.31, Art-Net, DDP, ESP-NOW, MQTT, Alexa and Hue | Off while other apps are off (`BoxRules.h:89-96`, `:124-126`; `BoxLock.h:407-408`) |
| Setup network | On a box nobody owns, WLED's setup pages still pass there, but not the lights and not `/win`; port 5380 is closed there |

The discovery reply is just enough to find the box and ask for its label:
`{"brand":"MCO","mac":…,"mcoBox":1,"port":5380,"owned":…}`
(`BoxRules.h:128-134`).

**Allow other apps on my Wi-Fi** is an owner setting (`apps`, home only). It is
off until an owner turns it on, and a new owner starts with it off
(`SecureBox.h:291-296`). With it on, other devices may change light only:
a state change over HTTP, `/ws`, UDP or MQTT passes only as one JSON object
whose keys are on the lighting list (`BoxRules.h:99-108`;
`wled00/mco_hooks.h:17`). Settings, wiring and firmware stay closed. A stored
preset still runs as stored, every key in it included, so the app should
advise a WLED factory reset before the first claim of a second-hand board.

## 5. Only firmware we signed

- An update is a 212-byte `MCOBOX2` header and the image. The header names the
  board, the security version, the image's size and digest, the server, and
  which of the two keys signed it (ECDSA P-256). The box checks the header
  (`release-check`) before it takes a byte of the image, and the digest
  before it marks the image bootable (`SignedUpdate.h`). Details:
  [release formats](release-formats.md).
- **Two signing keys**, a main and a spare, both public halves built into
  every secure image (`BoxLock.h:228`). If the main key is lost or stolen,
  the spare signs the replacement. If both are lost, no box can ever be
  updated again.
- **It stays with its server.** While away control is on, the box refuses a
  release that names another server (`SecureBox.h:367-368`;
  `SignedUpdate.h:84`).
- **The security floor.** A box keeps the highest security version that has
  proven healthy on it (10 minutes up and one completed session) and refuses
  any lower release (`SecurityFloor.h:23`, `:69-88`). If WLED's boot-loop
  handling starts an older image afterwards, that image runs in
  update-needed mode: the lights keep going, and every command except
  `release-check`, the update, `phones` and `leave` answers 426
  (`SecureBox.h:313-323`).
- **The other slot.** Once a secure image has proven healthy, it erases the
  other OTA slot unless that slot holds a secure MCO image, so a crash loop
  cannot start stock WLED (`OtherSlot.h:37-40`). Until then the slot holds
  whatever was there, which is why a first install starts with
  `erase_flash` ([README](../README.md#first-install)).
- The box reports the digest of the image it runs (`mcoImage`) and the
  release format it takes (`mcoRelease`) (`McoPower.cpp:777-778`), so an app
  can tell after the restart whether the new image runs.
- An update that is refused or cut off leaves the lights as they were
  (`UpdatePause.h`).

## 6. Chip encryption: not done

Flash encryption and Secure Boot v2 would keep a stolen chip from giving up
its keys and Wi-Fi password, and stop USB from installing other firmware.
Nothing in this tree turns them on. Until it does, a stolen box gives up what
its flash holds, the Wi-Fi password in WLED's settings file included. They are
permanent, need our own bootloader and a chip that supports Secure Boot v2
(ESP32 revision 3 or later, or ESP32-S3), and are to be tried first on a
board we can lose.

## Open questions

- **Memory.** WLED with one secure relay connection leaves little free heap.
  Only a board answers whether the second encrypted layer causes resets.
- **Encrypted settings.** Flash encryption does not by itself cover WLED's
  settings file system. The Wi-Fi password may have to move into encrypted
  NVS.
- **Licence.** A box that takes only our firmware raises a question under
  EUPL-1.2, which already requires us to offer the source of our changes.
  It goes to counsel before chip encryption.

## Consequences

- Home Assistant and the WLED app stop working with a box until its owner
  allows other apps, and then they change light only.
- The box can no longer be opened in a browser. Support uses the app.
- Someone with the label, the home Wi-Fi and the power switch can take over
  a box, by the recovery above. That is the recovery path, and it is
  accepted.
- Someone who can switch off the power can always turn the lights off.
- An outside security test comes before wide sales.
