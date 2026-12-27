#!/usr/bin/env bash
# Write a SHA256SUMS file for the flat release directory assembled by the
# release workflow. Paths are relative to that directory and sorted C-locale,
# so the checksum file itself is byte-identical when the inputs are.
set -euo pipefail

dir="${1:-}"
if [ -z "$dir" ] || [ ! -d "$dir" ]; then
  printf 'usage: write-checksums.sh <release-dir>\n' >&2
  exit 2
fi

mapfile -d '' files < <(
  cd "$dir"
  find . -maxdepth 1 -type f ! -name 'SHA256SUMS' ! -name 'SHA256SUMS.tmp' -printf '%P\0' | LC_ALL=C sort -z
)
if [ "${#files[@]}" -eq 0 ]; then
  printf 'write-checksums: no files in %s\n' "$dir" >&2
  exit 1
fi

tmp="$dir/SHA256SUMS.tmp"
(
  cd "$dir"
  sha256sum -- "${files[@]}"
) > "$tmp"
mv "$tmp" "$dir/SHA256SUMS"

printf 'wrote %s (%d files)\n' "$dir/SHA256SUMS" "${#files[@]}"
