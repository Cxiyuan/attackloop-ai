#!/bin/sh
# Keep only the dependency-installer markers in bbot's cache directory.
#
# bbot's DepsInstaller (bbot/core/helpers/depsinstaller/installer.py) records what it
# has installed inside the deps home's cache directory:
#
#   cache/<core_deps_hash>
#       the core-deps marker, an empty file created by `core_deps_cache_file.touch()`
#       whose name is `str(mmh3.hash(orjson.dumps(CORE_DEPS, option=OPT_SORT_KEYS)))`,
#       i.e. the decimal (possibly negative) integer string of a 32-bit hash;
#   cache/depsinstaller/setup_status.json
#       which core dependencies and per-module dependencies succeeded
#       (`self.setup_status_cache`).
#
# Those two are what make the next scan skip `install_core_deps()` (apt/ansible) and
# the module installer. The image's --network=none dry-run depends on that: with the
# markers gone, bbot would log "Installing ..." and the strict dry-run log checker
# would fail the build. Everything else in the cache is per-run state that the image
# must not ship (retire_cache, tldextract, depsinstaller/command_status,
# depsinstaller/minimal_git.config, and module_preload_cache, which bbot keeps as a
# file directly in cache/ and which embeds the module sources' state); the Dockerfile
# re-creates retire_cache.
#
# The marker is identified by name shape on purpose. bbot computes the name, and the
# hash function can change between bbot versions, but the name stays an integer
# string; this script requires exactly one such file and fails the build otherwise,
# so a changed layout is loud instead of silently shipping a scan that reinstalls.
#
# Usage: bbot-cache-preserve.sh <bbot cache dir>
set -eu

cache=${1:-}
if [ -z "$cache" ]; then
  echo "usage: bbot-cache-preserve.sh <bbot cache dir>" >&2
  exit 2
fi
if [ ! -d "$cache" ]; then
  echo "bbot-cache-preserve: $cache is not a directory" >&2
  exit 1
fi

marker=''
marker_count=0
candidates=''

for entry in "$cache"/*; do
  # Skip directories and the literal glob when the cache is empty.
  [ -f "$entry" ] || continue
  name=${entry##*/}
  digits=$name
  case "$name" in
    -*) digits=${name#-} ;;
  esac
  case "$digits" in
    '' | *[!0-9]*) continue ;;
  esac
  marker=$name
  marker_count=$((marker_count + 1))
  candidates="$candidates $name"
done

if [ "$marker_count" -ne 1 ]; then
  echo "bbot-cache-preserve: expected exactly one core-deps marker file (an integer-named file) in $cache, found $marker_count:$candidates" >&2
  echo "bbot-cache-preserve: if bbot changed how it names the marker, update the naming rule in this script and in the image's dry-run cleanup" >&2
  exit 1
fi

setup_status="$cache/depsinstaller/setup_status.json"
if [ ! -f "$setup_status" ]; then
  echo "bbot-cache-preserve: $setup_status is missing; the setup status is what lets the offline dry-run skip install_core_deps()" >&2
  exit 1
fi

# Everything else in cache/ is per-run state, including module_preload_cache (a file)
# and retire_cache/tldextract (directories). Removing it cannot touch the dependency
# installer's markers, which are the two entries kept here.
find "$cache" -mindepth 1 -maxdepth 1 ! -name "$marker" ! -name depsinstaller -exec rm -rf {} +
find "$cache/depsinstaller" -mindepth 1 -maxdepth 1 ! -name setup_status.json -exec rm -rf {} +

if [ ! -f "$cache/$marker" ]; then
  echo "bbot-cache-preserve: the core-deps marker $marker disappeared during cleanup" >&2
  exit 1
fi
if [ ! -f "$setup_status" ]; then
  echo "bbot-cache-preserve: $setup_status disappeared during cleanup" >&2
  exit 1
fi

echo "bbot-cache-preserve: kept core-deps marker $marker and depsinstaller/setup_status.json"
