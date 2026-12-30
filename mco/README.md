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

```
python3 mco/build.py build --env <env>
```

`mco/build.py` arrives in a later change of this series; until then nothing
under `mco/` builds a firmware. The relay origin is a build parameter and has
no default: a build without one has no cloud connection. No key or credential
is ever built into an image.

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

## Reporting a security problem

Use GitHub's private vulnerability reporting on this repository (Security tab,
Report a vulnerability). Please do not open a public issue for a vulnerability.

## Checks

`bash mco/hygiene.sh messages` and `bash mco/hygiene.sh tree` are the repository
hygiene checks that CI runs (`.github/workflows/mco.yaml`, job `hygiene`).
