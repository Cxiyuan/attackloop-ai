#!/usr/bin/env bash
# Install the pinned ShellCheck release used by CI (scripts/verify.sh --full).
#
# Upstream: https://github.com/koalaman/shellcheck/releases/tag/v0.12.0
# Asset:    shellcheck-v0.12.0.linux.x86_64.tar.xz
# SHA-256:  28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754
#
# Provenance note: upstream does not publish a checksums file for this release.
# The digest above is GitHub's asset digest for the official release asset and
# was reproduced by downloading the asset and hashing it (2026-12-27). Only the
# Linux x86_64 runner platform is pinned; an unknown platform fails closed.
#
# Audit: official koalaman/shellcheck release, statically linked binary, no
# install script and no post-install network access. It is only put on PATH.
set -euo pipefail

SHELLCHECK_VERSION="v0.12.0"
# Unlike most projects, shellcheck keeps the `v` in the asset name and in the
# directory inside it: the file is `shellcheck-v0.12.0.linux.x86_64.tar.xz`, so
# stripping the prefix here answers 404 from the release download URL.
SHELLCHECK_ASSET="shellcheck-${SHELLCHECK_VERSION}.linux.x86_64.tar.xz"
SHELLCHECK_SHA256="28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754"
SHELLCHECK_URL="https://github.com/koalaman/shellcheck/releases/download/${SHELLCHECK_VERSION}/${SHELLCHECK_ASSET}"

die() { printf 'install-shellcheck: %s\n' "$*" >&2; exit 1; }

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
  --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/$SHELLCHECK_ASSET" "$SHELLCHECK_URL"
printf '%s  %s\n' "$SHELLCHECK_SHA256" "$tmp/$SHELLCHECK_ASSET" | sha256sum -c -
tar -xJf "$tmp/$SHELLCHECK_ASSET" -C "$tmp" "shellcheck-${SHELLCHECK_VERSION}/shellcheck"
install -m 0755 "$tmp/shellcheck-${SHELLCHECK_VERSION}/shellcheck" "$dest/shellcheck"

if [ -n "${GITHUB_PATH:-}" ]; then
  printf '%s\n' "$dest" >> "$GITHUB_PATH"
fi

printf 'installed %s\n' "$("$dest/shellcheck" --version | head -n 1)"
