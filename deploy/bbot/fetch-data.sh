#!/bin/sh
# Download and verify the bbot module data pinned in data-lock.env.
#
# Every file is fetched with curl over HTTPS only (redirects must stay HTTPS),
# checked against the pinned byte size and SHA-256, and written under the target
# directory at the lock's relative path. The data is baked into the image; bbot
# scans read it through the module config instead of fetching the upstream URLs.
#
# Usage: fetch-data.sh <data-lock.env> <target-dir>
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <data-lock.env> <target-dir>" >&2
    exit 2
fi
lock_file="$1"
dest="$2"

[ -f "$lock_file" ] || { echo "missing data lock: $lock_file" >&2; exit 1; }
# shellcheck source=/dev/null
. "$lock_file"

mkdir -p "$dest"
sums="$dest/SHA256SUMS"
: > "$sums"

fetch() {
    url="$1"
    rel="$2"
    sha="$3"
    want_bytes="$4"
    out="$dest/$rel"
    mkdir -p "$(dirname "$out")"
    echo "fetching $url" >&2
    curl -fsSL --proto '=https' --proto-redir '=https' \
        --retry 6 --retry-all-errors --retry-delay 3 --connect-timeout 30 \
        -o "$out" "$url"
    got_bytes="$(wc -c < "$out" | tr -d ' ')"
    if [ "$got_bytes" != "$want_bytes" ]; then
        echo "size mismatch for $rel: want $want_bytes got $got_bytes" >&2
        exit 1
    fi
    printf '%s  %s\n' "$sha" "$rel" >> "$sums"
}

fetch "$DATA_SNMP_URL" "$DATA_SNMP_PATH" "$DATA_SNMP_SHA256" "$DATA_SNMP_BYTES"
fetch "$DATA_SSH_URL" "$DATA_SSH_PATH" "$DATA_SSH_SHA256" "$DATA_SSH_BYTES"
fetch "$DATA_FTP_URL" "$DATA_FTP_PATH" "$DATA_FTP_SHA256" "$DATA_FTP_BYTES"
fetch "$DATA_TELNET_URL" "$DATA_TELNET_PATH" "$DATA_TELNET_SHA256" "$DATA_TELNET_BYTES"
fetch "$DATA_VNC_URL" "$DATA_VNC_PATH" "$DATA_VNC_SHA256" "$DATA_VNC_BYTES"
fetch "$DATA_MSSQL_URL" "$DATA_MSSQL_PATH" "$DATA_MSSQL_SHA256" "$DATA_MSSQL_BYTES"
fetch "$DATA_MYSQL_URL" "$DATA_MYSQL_PATH" "$DATA_MYSQL_SHA256" "$DATA_MYSQL_BYTES"
fetch "$DATA_POSTGRES_URL" "$DATA_POSTGRES_PATH" "$DATA_POSTGRES_SHA256" "$DATA_POSTGRES_BYTES"
fetch "$DATA_RETIRE_JSREPO_URL" "$DATA_RETIRE_JSREPO_PATH" "$DATA_RETIRE_JSREPO_SHA256" "$DATA_RETIRE_JSREPO_BYTES"

(cd "$dest" && sha256sum -c "$sums")
rm -f "$sums"
