# Hardware acceptance

Every result below is NOT TESTED until it has been measured on a board.
Passing the host tests and the firmware builds says nothing about silicon.
Later tasks add one row per hardware claim.

| Claim | Where it comes from | Result |
|---|---|---|
| Home Assistant's WLED integration controls lighting (colour, brightness, presets) on a locked box with Allow other apps on; its sync switches, reboot and Wi-Fi changes are refused | The state filter: `mcoAdmitState` (`wled00/mco_hooks.h`) before every `/json`, `/ws`, UDP and MQTT parse, `rules::admitState` (`usermods/McoPower/BoxRules.h`); `/win` and the HTTP API over UDP and MQTT refused (`mcoAdmitApi`) | NOT TESTED |
| WLED's own web UI and the WLED app, which load `/`, are refused on a locked box, by design | `rules::refused`: `/` is not an app path (`usermods/McoPower/BoxRules.h`) | NOT TESTED |
| Alexa does not work on a locked box: the guard refuses `/description.xml` and `/api` | `rules::refused`: neither is an app path (`usermods/McoPower/BoxRules.h`) | NOT TESTED |
| On an unowned box's setup network, WLED's pages can set Wi-Fi but not the lights | The guard admits the setup network while nobody owns the box; `mcoAdmitState` refuses state changes while the apps are off, which they are until there is an owner | NOT TESTED |
| On an owned box, an arm followed by three power-ons each cut before 30 s opens the recovery claim on the next start, while two short power-ons and then one that lasts (a storm) open nothing. Unplugging the board reports `ESP_RST_POWERON`, and the count survives each cut. | `usermods/McoPower/PowerCount.h`; `Roster::begin` in `usermods/McoPower/Roster.h`; `secureRun` in `usermods/McoPower/BoxLock.h` | NOT TESTED |
| A box that has run this image keeps its list in the new record. Flashed back to an older image, the box reads that record as damaged: phone control on port 5380 locks while the lights keep running, until this image or a later one is flashed again. | `RosterRecord` in `usermods/McoPower/Roster.h` | NOT TESTED |
| Invitations stop at 11 phones, so a recovery's new owner always has a place. A list carried over from an older image that already holds 12 phones answers a recovery claim with 507 and changes nothing. | `maxAdded` and `Roster::claim` in `usermods/McoPower/Roster.h` | NOT TESTED |
| A box that starts without Wi-Fi opens WLED's setup AP, and a phone on that network cannot reach port 5380: the connection is closed at once, before any handshake. The same phone on the home network is answered. With the AP set to Always and the home Wi-Fi connected, a phone on the AP that dials the box's home-network address is closed too. | `SecureServer::accept_` and `viaSetupAp` in `usermods/McoPower/SecureServer.h`; `BoxAddress::isSetupAp` in `usermods/McoPower/BoxLock.h` | NOT TESTED |
| A crash-looping update returns to the previous image, which then reports update needed (426 to every command but `release-check`, the update itself, `phones` and `leave`, with the lights still running) only if the new one had proven healthy: 10 minutes of uptime and one completed session. An update that crashes sooner leaves the previous image working as before. | `SecurityFloor` in `usermods/McoPower/SecurityFloor.h` (NVS key `floor`); `secureRun` in `usermods/McoPower/BoxLock.h`; WLED's boot-loop swap, `wled00/util.cpp` | NOT TESTED |
