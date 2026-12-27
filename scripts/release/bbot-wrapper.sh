#!/bin/sh
# /usr/local/bin/bbot in the ARTEX image (installed from this file by the
# Dockerfile). It is a wrapper, not a symlink, for three reasons:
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
#    upgrade them: the wrapper always passes --no-deps and refuses
#    --install-all-deps/--force-deps/--retry-deps before doing anything else.
#
# Merge failures are fail-closed: running bbot without the image module config
# would silently fall back to the upstream SecLists/retire.js URLs, which the
# build is designed to avoid.

set -u

BBOT_SHARED_DEPS_DIR="${BBOT_SHARED_DEPS_DIR:-/opt/bbot-deps}"
export BBOT_SHARED_DEPS_DIR

image_config=/opt/bbot-deps/config/bbot.yml
merge_script=/opt/bbot-deps/config/merge-bbot-config.py
bbot_python=/opt/bbot/bin/python

install_deps_flag=''
has_no_deps=0
for arg in "$@"; do
  case "$arg" in
    --install-all-deps|--install-all-deps=*)
      install_deps_flag='--install-all-deps'
      ;;
    --force-deps|--force-deps=*)
      install_deps_flag='--force-deps'
      ;;
    --retry-deps|--retry-deps=*)
      install_deps_flag='--retry-deps'
      ;;
    --no-deps)
      has_no_deps=1
      ;;
  esac
done

if [ -n "$install_deps_flag" ]; then
  echo "bbot: refusing $install_deps_flag: module dependencies are installed at image build time from hashed locks, and a scan must not download them" >&2
  echo "bbot: run the scan without that flag; the wrapper always passes --no-deps" >&2
  exit 2
fi

if [ "$has_no_deps" -eq 0 ]; then
  set -- "$@" --no-deps
fi

if [ ! -r "$image_config" ]; then
  echo "bbot: the image module config $image_config is missing or unreadable; refusing to scan without the baked module data paths" >&2
  exit 1
fi

if [ ! -r "$merge_script" ]; then
  echo "bbot: the config merger $merge_script is missing or unreadable; refusing to scan without the baked module data paths" >&2
  exit 1
fi

if [ -n "${HOME:-}" ]; then
  user_config="$HOME/.config/bbot/bbot.yml"
  if ! mkdir -p "$HOME/.config/bbot"; then
    echo "bbot: cannot create $HOME/.config/bbot for the merged module config" >&2
    exit 1
  fi
  if ! "$bbot_python" "$merge_script" "$image_config" "$user_config"; then
    echo "bbot: failed to merge the image module config into $user_config; refusing to scan without the baked module data paths" >&2
    exit 1
  fi
fi

exec /opt/bbot/bin/bbot "$@"
