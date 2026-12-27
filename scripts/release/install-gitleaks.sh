#!/usr/bin/env bash
# Install the pinned gitleaks release used by the CI secret-scan job.
#
# Upstream: https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1
# Asset:    gitleaks_8.30.1_linux_x64.tar.gz
# SHA-256:  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
# The digest matches gitleaks_8.30.1_checksums.txt from the same release and
# GitHub's asset digest (verified 2026-12-27). Only Linux x86_64 is pinned.
#
# Audit: official gitleaks release, static Go binary, offline scanner (it reads
# the working tree and git history and prints nothing to the network). No
# install script.
set -euo pipefail

GITLEAKS_VERSION="8.30.1"
GITLEAKS_ASSET="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
GITLEAKS_URL="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GITLEAKS_ASSET}"

die() { printf 'install-gitleaks: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "only Linux runners are supported"
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) die "unsupported architecture $(uname -m); only x86_64 is pinned" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

dest="${RUNNER_TEMP:-/tmp}/artex-release-tools"
mkdir -p "$dest"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/$GITLEAKS_ASSET" "$GITLEAKS_URL"
printf '%s  %s\n' "$GITLEAKS_SHA256" "$tmp/$GITLEAKS_ASSET" | sha256sum -c -
tar -xzf "$tmp/$GITLEAKS_ASSET" -C "$tmp" gitleaks
install -m 0755 "$tmp/gitleaks" "$dest/gitleaks"

if [ -n "${GITHUB_PATH:-}" ]; then
  printf '%s\n' "$dest" >> "$GITHUB_PATH"
fi

printf 'installed gitleaks %s\n' "$("$dest/gitleaks" version)"
