#!/bin/sh
# Install the bbot module pip closure from requirements-bbot-modules.lock.
#
# pluginbase==1.0.1 is the only package in the lock without a wheel; its sdist is
# built with setuptools. To keep the build fully hash-verified, setuptools is
# pinned in the lock too: this script installs that one requirement first with
# --no-deps, then installs the rest with --no-build-isolation, so pip uses the
# locked backend instead of downloading an unhashed one.
#
# Usage: install-bbot-modules.sh <venv-python> <lock-file>
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <venv-python> <lock-file>" >&2
    exit 2
fi
python="$1"
lock="$2"

[ -f "$lock" ] || { echo "missing lock file: $lock" >&2; exit 1; }

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT INT TERM

# Extract the single setuptools requirement block: its version line followed by
# hash continuations, stopping at the first line without a trailing backslash.
# Comments outside the block (the lock header and the surrounding notes) are not
# part of it.
awk '/^setuptools==/ { inblock = 1 }
     inblock { print }
     inblock && !/\\$/ { exit }' "$lock" > "$tmp"
grep -q '^setuptools==' "$tmp" || {
    echo "setuptools is not pinned in $lock" >&2
    exit 1
}

"$python" -m pip install --no-cache-dir --no-compile --require-hashes --no-deps -r "$tmp"
"$python" -m pip install --no-cache-dir --no-compile --require-hashes --no-build-isolation -r "$lock"
