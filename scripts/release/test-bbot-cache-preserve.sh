#!/bin/sh
# Regression test for scripts/release/bbot-cache-preserve.sh.
#
# The image runs this helper after both strict dry-runs. bbot's DepsInstaller keeps
# two markers in the deps home cache: an empty file named after a 32-bit hash of
# CORE_DEPS (an integer string) and depsinstaller/setup_status.json. Only those may
# survive, because the --network=none dry-run (and every later scan) must skip
# install_core_deps(). This test builds throwaway cache layouts and checks that:
#
#  - every other file and directory in cache/ is removed (retire_cache, tldextract,
#    stray files, depsinstaller/command_status, depsinstaller/minimal_git.config);
#  - the integer-named marker and setup_status.json survive;
#  - a positive and a negative hash name are both accepted;
#  - zero or several candidate markers, and a missing setup_status.json, fail the
#    build (exit 1) *before* anything is deleted;
#  - a missing cache directory fails, and a missing argument is a usage error;
#  - the Dockerfile copies the helper and runs it after both dry-runs, and no longer
#    contains the old loose cleanup.
#
# Run: sh scripts/release/test-bbot-cache-preserve.sh
set -u

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
helper="$here/bbot-cache-preserve.sh"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

layout() {
  # layout <name> <marker or ""> : a cache dir with markers and per-run state.
  # ${1:?} and ${tmp:?} keep an unset variable from turning the rm into `rm -rf /`.
  name=${1:?layout needs a case name}
  root=${tmp:?layout needs the test temp dir}
  dir="$root/$name/cache"
  rm -rf "${root:?}/${name:?}"
  mkdir -p "$dir/depsinstaller/command_status" "$dir/retire_cache" "$dir/tldextract" "$dir/otherdir"
  touch "$dir/depsinstaller/setup_status.json" \
        "$dir/depsinstaller/command_status/job" \
        "$dir/depsinstaller/minimal_git.config" \
        "$dir/retire_cache/old" \
        "$dir/tldextract/db" \
        "$dir/notes.txt" \
        "$dir/123-456" \
        "$dir/12a" \
        "$dir/module_preload_cache"
  if [ -n "$2" ]; then
    touch "$dir/$2"
  fi
  printf '%s\n' "$dir"
}

run_helper() {
  sh "$helper" "$1" >"$tmp/out" 2>"$tmp/err"
  return $?
}

# 1. Negative hash name: everything else goes, both markers stay.
dir=$(layout negative -1234567890)
if ! run_helper "$dir"; then
  fail "a valid cache layout failed: $(cat "$tmp/err")"
else
  for gone in retire_cache tldextract otherdir notes.txt 123-456 12a module_preload_cache \
              depsinstaller/command_status depsinstaller/minimal_git.config; do
    if [ -e "$dir/$gone" ]; then
      fail "$gone was not removed from the cache"
    fi
  done
  [ -f "$dir/-1234567890" ] || fail "the core-deps marker was removed"
  [ -f "$dir/depsinstaller/setup_status.json" ] || fail "depsinstaller/setup_status.json was removed"
fi

# 2. Positive hash name is a marker too.
dir=$(layout positive 1298374655)
if ! run_helper "$dir"; then
  fail "a positive hash name was rejected: $(cat "$tmp/err")"
elif [ ! -f "$dir/1298374655" ]; then
  fail "the positive-named core-deps marker was removed"
fi

# 3. Two candidate markers: fail before deleting anything.
dir=$(layout two-markers -1234567890)
touch "$dir/987654321"
if run_helper "$dir"; then
  fail "two candidate markers were accepted"
fi
if [ ! -f "$dir/-1234567890" ] || [ ! -f "$dir/987654321" ]; then
  fail "a failing run deleted cache entries"
fi
if [ ! -f "$dir/depsinstaller/setup_status.json" ]; then
  fail "a failing run deleted setup_status.json"
fi

# 4. No candidate marker: fail.
dir=$(layout no-marker '')
if run_helper "$dir"; then
  fail "a cache without a core-deps marker was accepted"
fi
if [ ! -f "$dir/notes.txt" ]; then
  fail "a failing run deleted cache entries"
fi

# 5. Missing setup_status.json: fail before deleting anything.
dir=$(layout no-status -1234567890)
rm -f "$dir/depsinstaller/setup_status.json"
if run_helper "$dir"; then
  fail "a cache without depsinstaller/setup_status.json was accepted"
fi
if [ ! -f "$dir/notes.txt" ]; then
  fail "a failing run deleted cache entries"
fi

# 6. Missing cache directory and missing argument.
if run_helper "$tmp/does-not-exist"; then
  fail "a missing cache directory was accepted"
fi
if sh "$helper" >"$tmp/out" 2>"$tmp/err"; then
  fail "a missing argument was accepted"
fi
if ! grep -q "usage:" "$tmp/err"; then
  fail "a missing argument did not print a usage message ($(cat "$tmp/err"))"
fi

# 7. The Dockerfile copies the helper and calls it after both dry-runs.
dockerfile="$repo/Dockerfile"
if ! grep -qx 'COPY scripts/release/bbot-cache-preserve.sh /tmp/bbot-cache-preserve.sh' "$dockerfile"; then
  fail "the Dockerfile does not copy bbot-cache-preserve.sh"
fi
calls=$(grep -c '^    sh /tmp/bbot-cache-preserve.sh /opt/bbot-deps/cache; \\$' "$dockerfile")
if [ "$calls" -ne 2 ]; then
  fail "expected the helper to be called after both dry-runs, found $calls"
fi
if grep -q 'find /opt/bbot-deps/cache -mindepth 1' "$dockerfile"; then
  fail "the old loose cache cleanup is still in the Dockerfile"
fi
if ! grep -q 'rm -f /tmp/bbot-cache-preserve.sh$' "$dockerfile"; then
  fail "the helper copy is not removed at the end of the last dry-run"
fi

if [ "$failures" -ne 0 ]; then
  echo "bbot-cache-preserve tests: $failures FAILED" >&2
  exit 1
fi
echo "bbot-cache-preserve tests: PASS"
