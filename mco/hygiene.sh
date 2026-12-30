#!/usr/bin/env bash
# SPDX-License-Identifier: EUPL-1.2
#
# Repository hygiene checks, run by the `hygiene` job of .github/workflows/mco.yaml
# and by hand from the repository root:
#
#   bash mco/hygiene.sh messages [RANGE]   commit messages carry no AI attribution
#                                          and no Co-authored-by or Signed-off-by
#                                          trailer, in any case
#   bash mco/hygiene.sh tree               no credential names or key blocks in the tree
#
# RANGE is a git revision range; the default is <commit in mco/BASE>..HEAD, so
# every commit of the series is checked on every run.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

default_range() {
  local base
  read -r base _ < mco/BASE || true
  if [ -z "$base" ] || ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
    echo "mco/BASE does not start with a commit of this repository: '${base}'" >&2
    return 1
  fi
  printf '%s..HEAD' "$base"
}

check_messages() {
  local range count log hits status
  range="${1:-$(default_range)}"
  # git log runs on its own so that a bad range fails the script under set -e.
  count="$(git rev-list --count "$range")"
  if [ "$count" -eq 0 ]; then
    echo "messages: the range $range holds no commits, nothing was checked" >&2
    return 1
  fi
  log="$(git log --format='%h %s%n%b' "$range")"
  status=0
  hits="$(grep -inE '^[[:space:]]*(Co-authored-by|Signed-off-by):|Co-Authored-By: Claude|Generated with|noreply@anthropic\.com' <<<"$log")" || status=$?
  if [ "$status" -eq 0 ]; then
    printf 'AI attribution or a trailer in commit messages of %s:\n%s\n' "$range" "$hits" >&2
    return 1
  elif [ "$status" -ne 1 ]; then
    echo "messages: grep failed with status $status" >&2
    return "$status"
  fi
  echo "messages: clean ($count commits, $range)"
}

check_tree() {
  local status=0 hits
  # Only this script and the README hold the patterns themselves.
  hits="$(git grep -nE 'MCO_DEVICE_TOKEN|PRIVATE KEY|BEGIN EC PRIVATE' -- \
    ':!mco/README.md' ':!mco/hygiene.sh')" || status=$?
  if [ "$status" -eq 0 ]; then
    printf '%s\ntree: forbidden text found\n' "$hits" >&2
    return 1
  elif [ "$status" -ne 1 ]; then
    echo "tree: git grep failed with status $status" >&2
    return "$status"
  fi
  echo "tree: clean"
}

case "${1:-}" in
  messages) check_messages "${2:-}" ;;
  tree) check_tree ;;
  *) echo "usage: $0 messages [RANGE] | tree" >&2; exit 2 ;;
esac
