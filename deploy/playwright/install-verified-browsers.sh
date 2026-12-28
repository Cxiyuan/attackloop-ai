#!/bin/sh
# Download, verify and serve Playwright's browser archives for `playwright install`.
#
# Usage:
#   install-verified-browsers.sh <browser-lock.env> <workdir> <command...>
#
# The script reads the pinned URLs, paths and SHA-256 values from the lock file,
# downloads the three archives for the image architecture with curl over HTTPS
# only, verifies them with sha256sum, serves the tree from a loopback HTTP server,
# and runs the given command with PLAYWRIGHT_DOWNLOAD_HOST pointing at that server.
# The command is expected to be `playwright install chromium` and the matching
# playwright-core install; neither can reach the public CDN.
#
# The archives (about 340 MB) and the server are removed when the command exits.
set -eu

if [ "$#" -lt 3 ]; then
    echo "usage: $0 <browser-lock.env> <workdir> <command...>" >&2
    exit 2
fi
lock_file="$1"
workdir="$2"
shift 2

[ -f "$lock_file" ] || { echo "missing lock file: $lock_file" >&2; exit 1; }
# shellcheck source=/dev/null
. "$lock_file"

# Map the image architecture to the per-arch lock entries. dpkg is the authority
# inside the Debian image; an unknown value fails closed instead of guessing.
case "$(dpkg --print-architecture)" in
    amd64)
        CHROMIUM_URL="$PW_CHROMIUM_AMD64_URL"
        CHROMIUM_PATH="$PW_CHROMIUM_AMD64_PATH"
        CHROMIUM_SHA="$PW_CHROMIUM_AMD64_SHA256"
        CHROMIUM_BYTES="$PW_CHROMIUM_AMD64_BYTES"
        HEADLESS_URL="$PW_HEADLESS_AMD64_URL"
        HEADLESS_PATH="$PW_HEADLESS_AMD64_PATH"
        HEADLESS_SHA="$PW_HEADLESS_AMD64_SHA256"
        HEADLESS_BYTES="$PW_HEADLESS_AMD64_BYTES"
        FFMPEG_URL="$PW_FFMPEG_AMD64_URL"
        FFMPEG_PATH="$PW_FFMPEG_AMD64_PATH"
        FFMPEG_SHA="$PW_FFMPEG_AMD64_SHA256"
        FFMPEG_BYTES="$PW_FFMPEG_AMD64_BYTES"
        ;;
    arm64)
        CHROMIUM_URL="$PW_CHROMIUM_ARM64_URL"
        CHROMIUM_PATH="$PW_CHROMIUM_ARM64_PATH"
        CHROMIUM_SHA="$PW_CHROMIUM_ARM64_SHA256"
        CHROMIUM_BYTES="$PW_CHROMIUM_ARM64_BYTES"
        HEADLESS_URL="$PW_HEADLESS_ARM64_URL"
        HEADLESS_PATH="$PW_HEADLESS_ARM64_PATH"
        HEADLESS_SHA="$PW_HEADLESS_ARM64_SHA256"
        HEADLESS_BYTES="$PW_HEADLESS_ARM64_BYTES"
        FFMPEG_URL="$PW_FFMPEG_ARM64_URL"
        FFMPEG_PATH="$PW_FFMPEG_ARM64_PATH"
        FFMPEG_SHA="$PW_FFMPEG_ARM64_SHA256"
        FFMPEG_BYTES="$PW_FFMPEG_ARM64_BYTES"
        ;;
    *)
        echo "unsupported architecture: $(dpkg --print-architecture)" >&2
        exit 1
        ;;
esac

mkdir -p "$workdir"
rm -rf "$workdir/builds" "$workdir/SHA256SUMS" "$workdir/ready"

fetch() {
    url="$1"
    path="$2"
    sha="$3"
    want_bytes="$4"
    dest="$workdir/$path"
    mkdir -p "$(dirname "$dest")"
    echo "fetching $url" >&2
    # --proto/--proto-redir keep the whole chain on HTTPS; the CDN redirect to
    # storage.googleapis.com is HTTPS too. --retry-all-errors covers transient
    # 5xx and connection resets on the large archives.
    curl -fsSL --proto '=https' --proto-redir '=https' \
        --retry 8 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
        -o "$dest" "$url"
    got_bytes="$(wc -c < "$dest" | tr -d ' ')"
    if [ "$got_bytes" != "$want_bytes" ]; then
        echo "size mismatch for $path: want $want_bytes got $got_bytes" >&2
        exit 1
    fi
    printf '%s  %s\n' "$sha" "$path" >> "$workdir/SHA256SUMS"
}

fetch "$CHROMIUM_URL" "$CHROMIUM_PATH" "$CHROMIUM_SHA" "$CHROMIUM_BYTES"
fetch "$HEADLESS_URL" "$HEADLESS_PATH" "$HEADLESS_SHA" "$HEADLESS_BYTES"
fetch "$FFMPEG_URL" "$FFMPEG_PATH" "$FFMPEG_SHA" "$FFMPEG_BYTES"

# sha256sum -c verifies the exact bytes the build will serve to Playwright.
(cd "$workdir" && sha256sum -c SHA256SUMS)

# Serve the tree the way the CDN path layout looks to Playwright. A fixed loopback
# port is fine inside the build container; readiness is a separate marker file so
# the check does not download an archive.
port=18765
: > "$workdir/ready"
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$workdir" \
    >/tmp/playwright-archive-server.log 2>&1 &
server_pid=$!
cleanup() {
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    rm -rf "$workdir"
}
trap cleanup EXIT INT TERM

tries=0
while ! curl -fsS "http://127.0.0.1:$port/ready" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -ge 50 ]; then
        echo "local archive server did not start" >&2
        cat /tmp/playwright-archive-server.log >&2 || true
        exit 1
    fi
    sleep 0.2
done

# Playwright builds its download URL as <host>/<path>. Keep loopback out of any
# proxy configuration the build environment sets.
export PLAYWRIGHT_DOWNLOAD_HOST="http://127.0.0.1:$port"
export NO_PROXY="127.0.0.1,localhost"
export no_proxy="$NO_PROXY"

"$@"
