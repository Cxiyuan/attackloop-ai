#!/usr/bin/env bash
# Install the pinned Syft release used to generate CycloneDX SBOMs.
#
# Upstream: https://github.com/anchore/syft/releases/tag/v1.58.0
# Asset:    syft_1.58.0_linux_amd64.tar.gz
# SHA-256:  8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
# The digest matches syft_1.58.0_checksums.txt from the same release and
# GitHub's asset digest (verified 2026-12-27). Only Linux amd64 is pinned; the
# release workflow builds linux/amd64 images, so no arm64 copy is needed.
#
# Audit: official anchore/syft release, static Go binary, offline cataloger. It
# can perform an application update check over the network, so the release
# workflow sets SYFT_CHECK_FOR_APP_UPDATE=false; content is never uploaded.
set -euo pipefail

SYFT_VERSION="1.58.0"
SYFT_ASSET="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
SYFT_SHA256="8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8"
SYFT_URL="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${SYFT_ASSET}"

die() { printf 'install-syft: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "only Linux runners are supported"
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) die "unsupported architecture $(uname -m); only amd64 is pinned" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

dest="${RUNNER_TEMP:-/tmp}/artex-release-tools"
mkdir -p "$dest"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/$SYFT_ASSET" "$SYFT_URL"
printf '%s  %s\n' "$SYFT_SHA256" "$tmp/$SYFT_ASSET" | sha256sum -c -
tar -xzf "$tmp/$SYFT_ASSET" -C "$tmp" syft
install -m 0755 "$tmp/syft" "$dest/syft"

if [ -n "${GITHUB_PATH:-}" ]; then
  printf '%s\n' "$dest" >> "$GITHUB_PATH"
fi

SYFT_CHECK_FOR_APP_UPDATE=false "$dest/syft" version
