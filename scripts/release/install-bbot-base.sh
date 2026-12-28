#!/bin/sh
# Install the bbot base lock with its build backend pinned in the same file.
#
# wordninja==2.0.0 is the only package in requirements-bbot.lock without a wheel;
# its sdist is built with setuptools. setuptools and wheel are pinned in the lock
# itself: this script installs those two entries first with --no-deps, then
# installs the rest with --no-build-isolation, so pip never downloads an unhashed
# build backend. Verified with PIP_NO_INDEX=1 in a CPython 3.12 venv: the
# wordninja sdist builds against these pins with no downloads.
#
# Usage: install-bbot-base.sh <venv-python> <lock-file>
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

# Extract the setuptools and wheel requirement blocks: version line plus hash
# continuations. Comments between or after the blocks are not printed.
awk '/^(setuptools|wheel)==/ { inblock = 1 }
     inblock { print }
     inblock && !/\\$/ { inblock = 0 }' "$lock" > "$tmp"
grep -q '^setuptools==' "$tmp" || {
    echo "setuptools is not pinned in $lock" >&2
    exit 1
}
grep -q '^wheel==' "$tmp" || {
    echo "wheel is not pinned in $lock" >&2
    exit 1
}

"$python" -m pip install --no-cache-dir --no-compile --require-hashes --no-deps -r "$tmp"
"$python" -m pip install --no-cache-dir --no-compile --require-hashes --no-build-isolation -r "$lock"
