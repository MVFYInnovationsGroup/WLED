#!/usr/bin/env bash
# SPDX-License-Identifier: EUPL-1.2
#
# Two throwaway P-256 update keys for CI's secure builds:
#
#   bash mco/ci-throwaway-keys.sh OUT_DIR
#
# Writes OUT_DIR/main.txt and OUT_DIR/spare.txt, each the public point of a
# fresh key as `04` + 128 lowercase hex characters, the format of
# `build.py build --update-key`. The private halves live only in a private
# temporary folder (under $RUNNER_TEMP in CI, else $TMPDIR) and are deleted
# before the script returns. Nothing can sign for these keys afterwards, so an
# image built with them can never take a signed update. OUT_DIR must not exist.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 OUT_DIR" >&2
  exit 2
fi
out="$1"
if [[ -e "$out" ]]; then
  echo "$out already exists: choose a new folder" >&2
  exit 1
fi

umask 077
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/mco-keys.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

point() { # point NAME: a fresh key's uncompressed public point, as hex
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/$1.pem"
  # The last 65 bytes of the DER public key are 04 || X || Y.
  openssl ec -in "$work/$1.pem" -pubout -conv_form uncompressed -outform DER 2>/dev/null |
    tail -c 65 | od -An -v -tx1 | tr -d ' \n'
  rm -f -- "$work/$1.pem"
}

main="$(point main)"
spare="$(point spare)"
for key in "$main" "$spare"; do
  if [[ ! "$key" =~ ^04[0-9a-f]{128}$ ]]; then
    echo "openssl did not produce an uncompressed P-256 point" >&2
    exit 1
  fi
done
if [[ "$main" == "$spare" ]]; then
  echo "the two keys are the same" >&2
  exit 1
fi

mkdir -p -- "$out"
printf '%s\n' "$main" > "$out/main.txt"
printf '%s\n' "$spare" > "$out/spare.txt"
echo "Wrote two throwaway public update keys to $out"
