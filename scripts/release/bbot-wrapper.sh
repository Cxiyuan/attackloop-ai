#!/bin/sh
# /usr/local/bin/bbot in the ARTEX image (installed from this file by the
# Dockerfile). It is a wrapper, not a symlink, for four reasons:
#
# 1. bbot keeps install-once tools and libs under a deps home. Agent scans run as
#    the executor, whose HOME is a volume created at runtime, so the tools baked
#    into the image must live at a fixed path every invocation shares. That path is
#    pinned below and inherited values are ignored: a directory the executor can
#    write must never become bbot's deps home.
# 2. bbot reads $HOME/.config/bbot/bbot.yml. The image ships the module settings
#    that point medusa/legba at the baked SecLists wordlists, gowitness at the
#    pinned chromium and the dependency installer off; merge-bbot-config.py merges
#    those image-owned keys into that file on every invocation, so executor-run
#    scans and upgraded deployments get them without losing operator config.
# 3. Module pip and core dependencies are installed at build time from the hashed
#    locks (requirements-bbot*.lock). A scan must never install, resolve or upgrade
#    them: see "Dependency control" below.
# 4. bbot's behaviour can be redirected by environment variables and by argument
#    spellings that argparse resolves invisibly. Both channels are closed here.
#
# Merge failures, a missing option table or image config, HOME being unusable and
# the refused options are all fail-closed: scanning without the baked module config
# would fall back to the upstream SecLists/retire.js URLs, and scanning with the
# dependency installer reachable would download packages at run time.
#
# Out of scope by design: an operator who starts `/opt/bbot/bin/bbot` or
# `/opt/bbot/bin/python -m bbot` directly bypasses this wrapper. This file is the
# supported entry point (`bbot` on PATH); the image does not try to prevent a
# caller with root/exec access from running the venv interpreter itself.

set -u
# Arguments are inspected as words and re-emitted with set --; no globbing of
# operator input anywhere in this script.
set -f

# Pinned, not inherited. bbot uses this as its deps home, so an inherited value
# would let a scan load tools/libs from a directory the executor can write.
BBOT_SHARED_DEPS_DIR=/opt/bbot-deps
export BBOT_SHARED_DEPS_DIR

# Image-owned files live in a root-owned 0755 directory, not under the
# executor-writable /opt/bbot-deps: if the executor could replace the merged config,
# the merger or the option table, it could talk the wrapper out of every check below.
image_config=/opt/bbot-config/bbot.yml
merge_script=/opt/bbot-config/merge-bbot-config.py
options_file=/opt/bbot-config/bbot-cli-options.txt
bbot_python=/opt/bbot/bin/python

# bbot reads BBOT_TESTING (it switches the DNS helper into its test-mocking mode
# and turns processes into threads) and BBOT_TEST_CONFIG_DIR (it points the config
# directory away from $HOME). Either would defeat the merge below, so they are
# dropped from our environment and never reach bbot.
unset BBOT_TESTING BBOT_TEST_CONFIG_DIR

echo_err() {
  echo "bbot: $1" >&2
}

refuse() {
  echo_err "$1"
  exit 2
}

# Exact option names only. bbot's argparse resolves unambiguous abbreviations
# (--in -> --install-all-deps, --confi -> --config, --force- -> --force-deps), and a
# string comparison cannot see them; the table generated at build time is the only
# exact list. Anything not in it is refused with exit 2 instead of being passed on,
# so a spelling the wrapper did not classify can never reach bbot.
is_known_option() {
  grep -Fxq -- "$1" "$options_file"
}

# --- Dependency control -----------------------------------------------------
#
# Why the flags matter even though the image ships every dependency: bbot's
# installer runs install_core_deps() before it looks at deps.behavior, so
# --install-all-deps (or anything argparse resolves to it) can still trigger
# apt/ansible work from a scan. Three layers close that:
#
#   - the dependency-control flags are refused outright (exit 2);
#   - --no-deps is always passed, and `deps.behavior=disable` is appended as the
#     LAST config value, which wins over bbot.yml, secrets.yml, presets and every
#     earlier config option (bbot merges config options after the flags);
#   - config values that touch deps.* are refused, so the operator cannot style
#     their way around the second layer.

if [ ! -s "$options_file" ]; then
  echo_err "the bbot CLI option table $options_file is missing or empty; refusing to guess how bbot would parse this command line"
  exit 1
fi

argc=$#
i=0
in_config=0
has_value=0
config_values=''

while [ "$i" -lt "$argc" ]; do
  arg=$1
  shift
  i=$((i + 1))
  value=''
  has_value=0

  case "$arg" in
    --)
      # Refused, not passed on: the forced --no-deps/--config tail is appended after
      # the last argument, and after a `--` argparse would treat it as positional
      # arguments instead of options, silently dropping the dependency control.
      refuse "refusing '--': forced options (--no-deps, deps.behavior=disable) are appended after the last argument, and '--' would turn them into positional arguments"
      ;;
    --*)
      # Long option, possibly with an inline value (--config=key=value).
      name=${arg%%=*}
      if ! is_known_option "$name"; then
        refuse "refusing unknown or abbreviated option $name; write the exact option name from 'bbot --help' (bbot's argparse would resolve abbreviations like --in or --force- invisibly, and the wrapper refuses anything it cannot classify)"
      fi
      in_config=0
      case "$name" in
        --config)
          case "$arg" in
            *=*)
              # --config=value: argparse takes only the inline value, so the
              # following arguments are not config values.
              value=${arg#*=}
              has_value=1
              in_config=0
              ;;
            *)
              in_config=1
              continue
              ;;
          esac
          # --config=value falls through to the value checks below.
          ;;
        --no-deps|--ignore-failed-deps)
          case "$arg" in
            *=*)
              refuse "refusing $arg: $name is a flag and does not take a value"
              ;;
          esac
          # --no-deps is re-added exactly once below; --ignore-failed-deps is a
          # no-op without an installer and is mutually exclusive with --no-deps.
          continue
          ;;
        --install-all-deps|--force-deps|--retry-deps)
          refuse "refusing $name: module dependencies are installed at image build time from hashed locks, and a scan must not download or reinstall them"
          ;;
        *)
          set -- "$@" "$arg"
          continue
          ;;
      esac
      ;;
    -*)
      # Short option: exact names only, plus -cVALUE for the config option.
      if [ "$arg" = "-c" ]; then
        in_config=1
        continue
      fi
      if is_known_option "$arg"; then
        in_config=0
        set -- "$@" "$arg"
        continue
      fi
      case "$arg" in
        -c?*)
          value=${arg#-c}
          value=${value#=}
          has_value=1
          in_config=0
          ;;
        *)
          refuse "refusing combined or unknown short option $arg; write each option in full (bbot's argparse would split -vc into -v -c, and the wrapper cannot tell which short flag carries the -c config values)"
          ;;
      esac
      ;;
    *)
      if [ "$in_config" -eq 1 ]; then
        value=$arg
        has_value=1
      fi
      # A plain argument that is not a config value is appended after the esac.
      ;;
  esac

  if [ "$has_value" -eq 1 ]; then
    # The collected config values are re-emitted one per argument at the end, so a
    # value must be a single line of ordinary characters: a newline would split it
    # into extra arguments (for example --in or --name) and control characters
    # would do the same through bbot's own parsing.
    if [ -z "$value" ]; then
      refuse "refusing an empty config value: bbot's config parser rejects it, and the wrapper re-emits config values one per argument"
    fi
    # A value that starts with '-' is not a config value to argparse: it becomes an
    # option. --config=--in / -c--in would therefore inject --install-all-deps and
    # push the forced deps.behavior=disable out of the argument list.
    case "$value" in
      -*)
        refuse "refusing config value $value: it starts with '-', so bbot's argparse would read it as an option instead of a config value (--config=--in is --install-all-deps)"
        ;;
    esac
    # bbot strips the key with Python's str.strip(), which removes NBSP and every
    # other Unicode space, not only what the C locale calls [[:space:]]. A sed check
    # under LC_ALL=C misses `$'\u00a0deps.behavior=force_install'`, and bbot would
    # still see deps.behavior after stripping. Ask a fixed interpreter (the same venv
    # python that merges the config); if it cannot run, fail closed.
    if ! "$bbot_python" -c 'import sys; value = sys.argv[1]; raise SystemExit(0 if value.strip() == value else 3)' "$value"; then
      refuse "refusing config value '$value' with leading or trailing whitespace (including Unicode spaces): bbot strips it, so the wrapper cannot tell which option it sets"
    fi
    case "$value" in
      *'
'*)
        refuse "refusing a config value containing a newline: the wrapper re-emits config values one per argument, so a newline would inject extra bbot arguments"
        ;;
    esac
    if printf '%s' "$value" | LC_ALL=C grep -q '[[:cntrl:]]'; then
      refuse "refusing a config value containing a control character: it would be misparsed when the wrapper re-emits the config values"
    fi
    case "$value" in
      deps.behavior=disable)
        # Idempotent: the final argument list adds exactly one of these.
        continue
        ;;
      deps|deps.*|deps=*)
        refuse "refusing config option $value: the wrapper owns deps.*, because module dependencies come from the image and a scan must not install them"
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
  echo_err "HOME is unset or empty; the merged bbot module config has no place to go, and bbot would fall back to the upstream module URLs"
  exit 1
fi

if [ ! -r "$image_config" ]; then
  echo_err "the image module config $image_config is missing or unreadable; refusing to scan without the baked module data paths"
  exit 1
fi

if [ ! -r "$merge_script" ]; then
  echo_err "the config merger $merge_script is missing or unreadable; refusing to scan without the baked module data paths"
  exit 1
fi

user_config="$HOME/.config/bbot/bbot.yml"
if ! mkdir -p "$HOME/.config/bbot"; then
  echo_err "cannot create $HOME/.config/bbot for the merged module config"
  exit 1
fi
if ! "$bbot_python" "$merge_script" "$image_config" "$user_config"; then
  echo_err "failed to merge the image module config into $user_config; refusing to scan without the baked module data paths"
  exit 1
fi

# --- Final argument list ----------------------------------------------------

set -- "$@" --no-deps --config
if [ -n "$config_values" ]; then
  saved_ifs=$IFS
  IFS='
'
  # Word splitting on newlines is exactly what is wanted here (IFS is a newline and
  # the values were checked to contain none), and every value is re-quoted by set --.
  # shellcheck disable=SC2086
  for value in $config_values; do
    set -- "$@" "$value"
  done
  IFS=$saved_ifs
fi
set -- "$@" deps.behavior=disable

exec /opt/bbot/bin/bbot "$@"
