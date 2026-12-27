#!/bin/sh
# /usr/local/bin/bbot in the ARTEX image (installed from this file by the
# Dockerfile). It is a wrapper, not a symlink, for four reasons:
#
# 1. bbot keeps install-once tools and libs under $HOME by default. Agent scans
#    run as the executor, whose HOME is a volume created at runtime, so the tools
#    baked into the image must live at a fixed path every invocation shares.
# 2. bbot reads $HOME/.config/bbot/bbot.yml. The image ships the module settings
#    that point medusa/legba at the baked SecLists wordlists and gowitness at the
#    pinned chromium; merge-bbot-config.py merges those image-owned keys into that
#    file on every invocation, so executor-run scans and upgraded deployments get
#    them without losing operator config.
# 3. Module pip dependencies are installed at build time from the hashed locks
#    (requirements-bbot-modules.lock). A scan must never install, resolve or
#    upgrade them: see "Dependency control" below.
# 4. bbot's behaviour can be redirected by environment variables and by config
#    options that are applied after the dependency flags. Both channels are closed
#    here, before anything runs.
#
# Merge failures, a missing image config, HOME being unusable and the refused
# options are all fail-closed: scanning without the baked module config would fall
# back to the upstream SecLists/retire.js URLs, and scanning with the dependency
# installer enabled would download module deps at run time.
#
# Out of scope by design: an operator who starts `/opt/bbot/bin/bbot` or
# `/opt/bbot/bin/python -m bbot` directly bypasses this wrapper. This file is the
# supported entry point (`bbot` on PATH); the image does not try to prevent a
# caller with root/exec access from running the venv interpreter itself.

set -u
# Every argument is passed through verbatim; no pathname expansion of operator
# input, and the config values re-emitted below keep their exact bytes.
set -f

BBOT_SHARED_DEPS_DIR="${BBOT_SHARED_DEPS_DIR:-/opt/bbot-deps}"
export BBOT_SHARED_DEPS_DIR

image_config=/opt/bbot-deps/config/bbot.yml
merge_script=/opt/bbot-deps/config/merge-bbot-config.py
bbot_python=/opt/bbot/bin/python

# bbot reads BBOT_TESTING (it switches the DNS helper into its test-mocking mode
# and turns processes into threads) and BBOT_TEST_CONFIG_DIR (it points the config
# directory away from $HOME). Either would defeat the merge below, so they are
# dropped from our environment and never reach bbot.
unset BBOT_TESTING BBOT_TEST_CONFIG_DIR

# --- Dependency control -----------------------------------------------------
#
# bbot resolves dependency options in this order: --retry-deps/--force-deps/
# --no-deps/--ignore-failed-deps set deps.behavior, and only afterwards the
# -c/--config options are merged, last one winning. So a bare --no-deps would be
# overridden by `-c deps.behavior=force_install`, by a preset, or by the operator's
# own bbot.yml/secrets.yml. Two things close that:
#
#   - the dependency-control flags are refused outright (exit 2), including their
#     unambiguous abbreviations, since argparse accepts those too;
#   - --no-deps is always passed, and `deps.behavior=disable` is appended as the
#     LAST config value, which wins over every file/preset/earlier -c source.
#
# -c/--config takes nargs="*" and argparse keeps only the last occurrence, so a
# second config flag would silently drop the operator's options (API keys, module
# settings). The loop below rebuilds the argument list: every config value is
# collected, kept in order, and re-emitted in one --config group at the end with
# the dep override after it.

argc=$#
i=0
in_config=0
config_values=''

while [ "$i" -lt "$argc" ]; do
  arg=$1
  shift
  i=$((i + 1))
  value=''

  case "$arg" in
    # An exact or unambiguous abbreviation of the dependency flags. --force (bbot's
    # force-start flag) does not match --force-d*, and the --no-deps prefixes below
    # mean "do not install" already.
    --ins*|--force-d*|--ret*)
      echo "bbot: refusing $arg: module dependencies are installed at image build time from hashed locks, and a scan must not download them" >&2
      echo "bbot: run the scan without that flag; the wrapper always passes --no-deps" >&2
      exit 2
      ;;
    --no|--no-d|--no-de|--no-dep|--no-deps)
      # Dropped here; a single --no-deps is added to the final list below.
      continue
      ;;
    --ign*)
      # Harmless (it never installs anything) but mutually exclusive with the
      # --no-deps this wrapper always adds, so it would make argparse fail. Dropped
      # rather than refused: with the dependency system disabled it is a no-op.
      continue
      ;;
    # -c/--config and the abbreviations argparse accepts (--co, --con, --conf).
    -c|--co|--con|--conf|--config)
      in_config=1
      continue
      ;;
    -c?*)
      value=${arg#-c}
      value=${value#=}
      in_config=0
      ;;
    --config=?*|--conf=?*|--con=?*|--co=?*)
      value=${arg#*=}
      in_config=0
      ;;
    -*)
      in_config=0
      ;;
    *)
      if [ "$in_config" -eq 1 ]; then
        value=$arg
      fi
      ;;
  esac

  if [ -n "$value" ]; then
    case "$value" in
      deps.behavior=disable)
        # Idempotent: the final list adds exactly one of these anyway.
        continue
        ;;
      deps|deps.*|deps=*)
        echo "bbot: refusing config option $value: the wrapper owns deps.*, because module dependencies come from the image and a scan must not install them" >&2
        exit 2
        ;;
    esac
    config_values="${config_values}${config_values:+
}${value}"
    continue
  fi

  set -- "$@" "$arg"
done

# --- HOME and the merged module config --------------------------------------

if [ -z "${HOME:-}" ]; then
  echo "bbot: HOME is unset or empty; the merged bbot module config has no place to go, and bbot would fall back to the upstream module URLs" >&2
  exit 1
fi

if [ ! -r "$image_config" ]; then
  echo "bbot: the image module config $image_config is missing or unreadable; refusing to scan without the baked module data paths" >&2
  exit 1
fi

if [ ! -r "$merge_script" ]; then
  echo "bbot: the config merger $merge_script is missing or unreadable; refusing to scan without the baked module data paths" >&2
  exit 1
fi

user_config="$HOME/.config/bbot/bbot.yml"
if ! mkdir -p "$HOME/.config/bbot"; then
  echo "bbot: cannot create $HOME/.config/bbot for the merged module config" >&2
  exit 1
fi
if ! "$bbot_python" "$merge_script" "$image_config" "$user_config"; then
  echo "bbot: failed to merge the image module config into $user_config; refusing to scan without the baked module data paths" >&2
  exit 1
fi

# --- Final argument list ----------------------------------------------------

set -- "$@" --no-deps --config
if [ -n "$config_values" ]; then
  saved_ifs=$IFS
  IFS='
'
  # Word splitting on newlines is exactly what is wanted here (IFS is a newline,
  # globbing is off via `set -f`), and every value is re-quoted by set --.
  # shellcheck disable=SC2086
  for value in $config_values; do
    set -- "$@" "$value"
  done
  IFS=$saved_ifs
fi
set -- "$@" deps.behavior=disable

exec /opt/bbot/bin/bbot "$@"
