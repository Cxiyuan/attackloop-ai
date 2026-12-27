#!/usr/bin/env bash
# Scan the working tree and git history for secrets with the pinned gitleaks
# release (CI installs it with scripts/release/install-gitleaks.sh).
#
# The allowlist in scripts/release/gitleaks.toml is deliberately narrow: it
# covers the synthetic credentials this repository embeds in its redaction and
# secret-detection tests, plus three reviewed false positives (pinned checksum
# constants and one removed test-only key in history). It does not exempt any
# production path wholesale; a new finding outside those rule/path pairs fails
# the job until it is reviewed.
set -euo pipefail

cd "$(dirname "$0")/../.."

GITLEAKS_BIN="${GITLEAKS_BIN:-gitleaks}"
if ! command -v "$GITLEAKS_BIN" >/dev/null 2>&1; then
  printf 'scan-secrets: gitleaks not found in PATH (set GITLEAKS_BIN)\n' >&2
  exit 127
fi

config="scripts/release/gitleaks.toml"
[ -f "$config" ] || { printf 'scan-secrets: missing %s\n' "$config" >&2; exit 1; }

# `gitleaks dir` skips dot-directories, so .github is scanned explicitly. The
# git scan covers every tracked file's history, including dotfiles.
printf '==> gitleaks dir (working tree)\n'
"$GITLEAKS_BIN" dir --config "$config" --redact --no-banner .
printf '==> gitleaks dir (.github)\n'
"$GITLEAKS_BIN" dir --config "$config" --redact --no-banner .github
printf '==> gitleaks git (history)\n'
"$GITLEAKS_BIN" git --config "$config" --redact --no-banner .

printf 'secret scan passed\n'
