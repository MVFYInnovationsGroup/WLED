#!/usr/bin/env bash
# SPDX-License-Identifier: EUPL-1.2
#
# Host tests of MCO for WLED. Run from anywhere; it works from the repository
# root. Needs a C++17 compiler, OpenSSL headers and libraries (libssl-dev) and
# python3. No keys, services or boards are used.
#
# Every mco/test/*_test.cpp is compiled and run. Every mco/test/*_probe.cpp is
# built only, into $MCO_PROBES_OUT when set. Every mco/test_*.py runs with
# python3 -B. New tests need no edit to this script. A test file says how it is
# built in markers among its first 10 lines:
#
#   // mco-test: <flags>          extra compiler flags, for example -lcrypto
#   // mco-test: staged           not built here: mco/test_staged.py builds it
#                                 against a staged copy of wled00/
#   // mco-test-args: noise-vectors
#                                 run it with mco/vectors/noise_vectors.json,
#                                 flattened to "name value" lines, as its argument
#   // mco-test-mbedtls: <flags>  also build it with -DMCO_TEST_MBEDTLS against
#                                 mbedTLS in $MCO_MBEDTLS_PREFIX, with these flags
#                                 added, and run that too. Without the library
#                                 the file is skipped, or the script fails when
#                                 MCO_REQUIRE_MBEDTLS=1. With it set, the script
#                                 also fails unless every marked file ran on
#                                 mbedTLS, noise_test.cpp and secure_test.cpp
#                                 among them.
#
# The count printed after PASS is static: the number of CHECK( and assert(
# statements in the source (the tests are single main()s with no case counter).
# For a Python test it is the count unittest reports.
set -euo pipefail
# A relative MCO_PROBES_OUT means relative to the caller's directory.
if [[ -n "${MCO_PROBES_OUT:-}" && "$MCO_PROBES_OUT" != /* ]]; then
  MCO_PROBES_OUT="$PWD/$MCO_PROBES_OUT"
fi
cd "$(dirname "$0")/.."

cxx="${CXX:-c++}"

# Homebrew keeps OpenSSL outside the default macOS compiler paths.
# Prefer an existing toolchain and limit this fallback to the test process.
if [[ "$(uname -s)" == Darwin ]] && command -v brew >/dev/null 2>&1 &&
   ! echo '#include <openssl/core_names.h>' | "$cxx" -E -x c++ - >/dev/null 2>&1; then
  openssl_prefix="$(brew --prefix openssl@3 2>/dev/null || true)"
  if [[ -n "$openssl_prefix" && -f "$openssl_prefix/include/openssl/core_names.h" ]]; then
    export CPATH="${CPATH:+$CPATH:}$openssl_prefix/include"
    export LIBRARY_PATH="${LIBRARY_PATH:+$LIBRARY_PATH:}$openssl_prefix/lib"
  fi
fi

out="$(mktemp -d)"
trap 'rm -rf -- "$out"' EXIT
probes="${MCO_PROBES_OUT:-$out/probes}"
mkdir -p -- "$probes"

# The value of a marker in the first 10 lines of a file, or nothing.
marker() { # marker NAME FILE
  sed -n 1,10p "$2" | sed -n "s|^// $1: *||p" | sed -n 1p
}

# Static count of the checks in a C++ test source.
count_checks() {
  grep -v '^[[:space:]]*#[[:space:]]*define' "$1" |
    grep -oE '(^|[^A-Za-z0-9_])(CHECK|assert)\(' | wc -l | tr -d ' '
}

# The published Noise vectors as "name value" lines, which the box's test reads.
flatten_noise_vectors() {
  python3 -B - mco/vectors/noise_vectors.json <<'PY' > "$out/noise-vectors.txt"
import json, sys
for v in json.load(open(sys.argv[1]))["vectors"]:
    print("protocol", v["protocol_name"])
    for name, value in v.items():
        if name not in ("protocol_name", "messages"):
            print(name, value[0] if isinstance(value, list) else value)
    for m in v["messages"]:
        print("payload", m["payload"] or "-")
        print("ciphertext", m["ciphertext"])
PY
}

mbedtls_ready() {
  [[ -n "${MCO_MBEDTLS_PREFIX:-}" && -f "$MCO_MBEDTLS_PREFIX/include/mbedtls/ecp.h" ]]
}

compile() { # compile OUTPUT SOURCE FLAGS...
  local bin="$1" src="$2"
  shift 2
  "$cxx" -std=c++17 -Wall -Wextra -Werror -Iusermods/McoPower -Imco/test "$src" "$@" -o "$bin"
}

run() { # run FILE LABEL BINARY [ARGS...]
  local file="$1" label="$2"
  shift 2
  if ! "$@"; then
    echo "FAIL $label" >&2
    exit 1
  fi
  echo "PASS $label ($(count_checks "$file") checks)"
}

shopt -s nullglob
tests=(mco/test/*_test.cpp)
# The box's crypto: these must run on mbedTLS when MCO_REQUIRE_MBEDTLS=1.
mbedtls_required=(mco/test/noise_test.cpp mco/test/secure_test.cpp)
staged=() mbedtls_marked=() mbedtls_ran=()
probe_sources=(mco/test/*_probe.cpp)
pytests=(mco/test_*.py)

if [[ ${#tests[@]} -eq 0 ]]; then
  echo "No mco/test/*_test.cpp found: nothing would be tested" >&2
  exit 1
fi
# A source that is neither a test nor a probe would never be built.
stray=()
for src in mco/test/*.cpp; do
  [[ "$src" == *_test.cpp || "$src" == *_probe.cpp ]] || stray+=("$src")
done
if [[ ${#stray[@]} -gt 0 ]]; then
  printf 'Not named *_test.cpp or *_probe.cpp, so never built: %s\n' "${stray[@]}" >&2
  exit 1
fi

for src in ${tests[@]+"${tests[@]}"}; do
  name="$(basename "$src" .cpp)"
  flags="$(marker mco-test "$src")"
  if [[ -n "$(marker mco-test-mbedtls "$src")" ]]; then mbedtls_marked+=("$src"); fi
  if [[ "$flags" == staged ]]; then
    staged+=("$src")
    echo "Staged: $src (built by mco/test_staged.py)"
    continue
  fi
  args=()
  if [[ "$(marker mco-test-args "$src")" == noise-vectors ]]; then
    flatten_noise_vectors
    args=("$out/noise-vectors.txt")
  fi
  read -r -a flag_list <<<"$flags"
  compile "$out/$name" "$src" ${flag_list[@]+"${flag_list[@]}"}
  run "$src" "$src" "$out/$name" ${args[@]+"${args[@]}"}

  if [[ -n "$(marker mco-test-mbedtls "$src")" ]]; then
    if mbedtls_ready; then
      read -r -a mbed_flags <<<"$(marker mco-test-mbedtls "$src")"
      compile "$out/$name-mbed" "$src" -DMCO_TEST_MBEDTLS \
        "-I$MCO_MBEDTLS_PREFIX/include" "-L$MCO_MBEDTLS_PREFIX/lib" -lmbedcrypto \
        ${mbed_flags[@]+"${mbed_flags[@]}"}
      run "$src" "$src (mbedTLS)" "$out/$name-mbed" ${args[@]+"${args[@]}"}
      mbedtls_ran+=("$src")
    elif [[ "${MCO_REQUIRE_MBEDTLS:-}" == 1 ]]; then
      echo "mbedTLS is required (MCO_REQUIRE_MBEDTLS=1) but MCO_MBEDTLS_PREFIX has no headers: $src" >&2
      exit 1
    else
      echo "Skipping mbedTLS: $src"
    fi
  fi
done

# Nothing else builds a staged test.
if [[ ${#staged[@]} -gt 0 && ! -f mco/test_staged.py ]]; then
  echo "Marked staged, but mco/test_staged.py, which builds them, is missing: ${staged[*]}" >&2
  exit 1
fi

# When mbedTLS is required, every marked file ran on it, the box's crypto
# among them: a marker removed or a file staged would otherwise skip it.
if [[ "${MCO_REQUIRE_MBEDTLS:-}" == 1 ]]; then
  for need in "${mbedtls_required[@]}"; do
    found=0
    for ran in ${mbedtls_ran[@]+"${mbedtls_ran[@]}"}; do
      if [[ "$ran" == "$need" ]]; then found=1; fi
    done
    if [[ $found -eq 0 ]]; then
      echo "mbedTLS is required (MCO_REQUIRE_MBEDTLS=1) but $need did not run on it" >&2
      exit 1
    fi
  done
  if [[ ${#mbedtls_ran[@]} -ne ${#mbedtls_marked[@]} ]]; then
    printf 'mbedTLS is required (MCO_REQUIRE_MBEDTLS=1) but %s of these %s marked files ran on it: %s\n' \
      "${#mbedtls_ran[@]}" "${#mbedtls_marked[@]}" "${mbedtls_marked[*]}" >&2
    exit 1
  fi
fi

# Probes are the box's side of the interop tests of other repositories. Here
# they only have to build.
for src in ${probe_sources[@]+"${probe_sources[@]}"}; do
  name="$(basename "$src" .cpp)"
  flags="$(marker mco-test "$src")"
  read -r -a flag_list <<<"$flags"
  compile "$probes/$name" "$src" ${flag_list[@]+"${flag_list[@]}"}
  echo "BUILT $src -> $probes/$name"
done

for src in ${pytests[@]+"${pytests[@]}"}; do
  if ! python3 -B "$src" >"$out/py.log" 2>&1; then
    cat "$out/py.log" >&2
    echo "FAIL $src" >&2
    exit 1
  fi
  ran="$(sed -n 's/^Ran \([0-9]*\) test.*/\1/p' "$out/py.log" | sed -n 1p)"
  echo "PASS $src (${ran:-?} tests)"
done

echo "mco/test.sh: all host tests passed"
