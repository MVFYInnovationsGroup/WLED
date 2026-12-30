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
