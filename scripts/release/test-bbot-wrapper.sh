#!/bin/sh
# Local regression test for scripts/release/bbot-wrapper.sh (the image's
# /usr/local/bin/bbot). It builds a throwaway /opt-like layout, points a copy of
# the wrapper at it, and checks the behaviour the image relies on:
#
# - the image module config is merged into $HOME/.config/bbot/bbot.yml and handed
#   to bbot, with operator keys preserved;
# - --no-deps is always passed and never duplicated;
# - the dependency-installing flags are refused with exit 2 and bbot is not run;
# - a missing/unreadable image config or a failed merge exits 1 and bbot is not
#   run, instead of scanning with the upstream module URLs;
# - a symlinked user config is refused.
#
# Uses bash-free POSIX sh and a Python with PyYAML for the merger. Run:
#
#   sh scripts/release/test-bbot-wrapper.sh            # PYTHON=python3 by default
#   PYTHON=/opt/bbot/bin/python sh scripts/release/test-bbot-wrapper.sh
set -u

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
wrapper_src="$here/bbot-wrapper.sh"
merge_src="$here/merge-bbot-config.py"
image_config_src="$repo/deploy/bbot/bbot.yml"
python=${PYTHON:-python3}

if ! "$python" -c 'import yaml' >/dev/null 2>&1; then
  echo "SKIP: $python has no PyYAML; run with PYTHON=/opt/bbot/bin/python (or a venv with PyYAML)"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# Throwaway layout: <tmp>/deps mirrors /opt/bbot-deps, <tmp>/bin/bbot is a stub
# that records its arguments, <tmp>/wrapper.sh is the wrapper with those paths.
mkdir -p "$tmp/deps/config" "$tmp/bin"
cp "$image_config_src" "$tmp/deps/config/bbot.yml"
cp "$merge_src" "$tmp/deps/config/merge-bbot-config.py"
cat > "$tmp/bin/bbot" <<'STUB'
#!/bin/sh
printf '%s\n' "$@" > "$BBOT_STUB_ARGS"
echo "bbot-stub: $*"
STUB
chmod 0755 "$tmp/bin/bbot"
sed -e "s|/opt/bbot-deps|$tmp/deps|g" \
    -e "s|/opt/bbot/bin/python|$python|g" \
    -e "s|exec /opt/bbot/bin/bbot|exec $tmp/bin/bbot|g" \
    "$wrapper_src" > "$tmp/wrapper.sh"
chmod 0755 "$tmp/wrapper.sh"
args="$tmp/args"
BBOT_STUB_ARGS="$args"
export BBOT_STUB_ARGS

run_wrapper() {
  home=$1
  shift
  rm -f "$args"
  HOME="$home" "$tmp/wrapper.sh" "$@"
}

# 1. Fresh HOME: merge happens, --no-deps is added, bbot receives the args.
home="$tmp/home-fresh"
mkdir -p "$home"
if ! run_wrapper "$home" --target example.com -m sslcert >"$tmp/out1" 2>"$tmp/err1"; then
  fail "fresh HOME run exited $? ($(cat "$tmp/err1"))"
fi
if [ ! -f "$home/.config/bbot/bbot.yml" ]; then
  fail "the wrapper did not create $home/.config/bbot/bbot.yml"
elif ! head -n 1 "$home/.config/bbot/bbot.yml" | grep -qx '# artex-bbot-config-v2'; then
  fail "the merged config does not start with the version marker"
elif ! grep -q '/opt/bbot-deps/data/seclists/snmp-communities.txt' "$home/.config/bbot/bbot.yml"; then
  fail "the merged config does not carry the image medusa wordlist path"
fi
if [ "$(cat "$args" 2>/dev/null)" != "--target
example.com
-m
sslcert
--no-deps" ]; then
  fail "unexpected bbot arguments: $(tr '\n' ' ' < "$args" 2>/dev/null)"
fi

# 2. An explicit --no-deps is not duplicated.
if ! run_wrapper "$home" -t example.com --no-deps >"$tmp/out2" 2>"$tmp/err2"; then
  fail "explicit --no-deps run exited non-zero ($(cat "$tmp/err2"))"
fi
if [ "$(grep -c '^--no-deps$' "$args" 2>/dev/null)" -ne 1 ]; then
  fail "expected exactly one --no-deps, got: $(tr '\n' ' ' < "$args" 2>/dev/null)"
fi

# 3. Dependency-installing flags are refused with exit 2 and bbot never runs.
for flag in --install-all-deps --force-deps --retry-deps; do
  rm -f "$args"
  HOME="$home" "$tmp/wrapper.sh" -t example.com "$flag" >"$tmp/out3" 2>"$tmp/err3"
  status=$?
  if [ "$status" -ne 2 ]; then
    fail "$flag exited $status, want 2"
  fi
  if [ -f "$args" ]; then
    fail "$flag still ran bbot"
  fi
  if ! grep -q "refusing $flag" "$tmp/err3"; then
    fail "$flag did not print a refusal on stderr ($(cat "$tmp/err3"))"
  fi
done

# 4. Operator keys survive: existing config with extra module settings and a
#    sub-key the image does not own.
home2="$tmp/home-existing"
mkdir -p "$home2/.config/bbot"
cat > "$home2/.config/bbot/bbot.yml" <<'OLD'
modules:
  http:
    threads: 10
  medusa:
    snmp_wordlist: https://old.invalid/snmp.txt
    concurrency: 9
dns:
  timeout: 7
OLD
if ! run_wrapper "$home2" -t example.com >"$tmp/out4" 2>"$tmp/err4"; then
  fail "existing config run exited non-zero ($(cat "$tmp/err4"))"
fi
for needle in "threads: 10" "concurrency: 9" "timeout: 7" \
              "snmp_wordlist: /opt/bbot-deps/data/seclists/snmp-communities.txt"; do
  if ! grep -q "$needle" "$home2/.config/bbot/bbot.yml"; then
    fail "merged existing config lost $needle"
  fi
done
if [ ! -f "$home2/.config/bbot/bbot.yml.artex-backup" ]; then
  fail "the pre-merge config was not backed up"
fi

# 5. Missing image config: fail closed, bbot never runs, no config is written.
home3="$tmp/home-missing"
mkdir -p "$home3"
mv "$tmp/deps/config/bbot.yml" "$tmp/deps/config/bbot.yml.hidden"
rm -f "$args"
HOME="$home3" "$tmp/wrapper.sh" -t example.com >"$tmp/out5" 2>"$tmp/err5"
status=$?
if [ "$status" -ne 1 ]; then
  fail "missing image config exited $status, want 1"
fi
if [ -f "$args" ]; then
  fail "bbot ran without the image module config"
fi
if ! grep -q "refusing" "$tmp/err5"; then
  fail "missing image config did not print a refusal ($(cat "$tmp/err5"))"
fi
if [ -e "$home3/.config/bbot/bbot.yml" ]; then
  fail "a config was written although the image config was missing"
fi
mv "$tmp/deps/config/bbot.yml.hidden" "$tmp/deps/config/bbot.yml"

# 6. Merge failure (untagged image config): fail closed, bbot never runs.
cp "$tmp/deps/config/bbot.yml" "$tmp/deps/config/bbot.yml.good"
grep -v '^# artex-bbot-config-v2$' "$tmp/deps/config/bbot.yml.good" > "$tmp/deps/config/bbot.yml"
rm -f "$args"
HOME="$home" "$tmp/wrapper.sh" -t example.com >"$tmp/out6" 2>"$tmp/err6"
status=$?
if [ "$status" -ne 1 ]; then
  fail "failed merge exited $status, want 1"
fi
if [ -f "$args" ]; then
  fail "bbot ran after a failed merge"
fi
if ! grep -q "failed to merge" "$tmp/err6"; then
  fail "failed merge did not print an error ($(cat "$tmp/err6"))"
fi
mv "$tmp/deps/config/bbot.yml.good" "$tmp/deps/config/bbot.yml"

# 7. Symlinked user config: refused, bbot never runs.
home4="$tmp/home-symlink"
mkdir -p "$home4/.config/bbot"
printf 'modules:\n  http:\n    threads: 3\n' > "$tmp/shared.yml"
ln -s "$tmp/shared.yml" "$home4/.config/bbot/bbot.yml"
rm -f "$args"
HOME="$home4" "$tmp/wrapper.sh" -t example.com >"$tmp/out7" 2>"$tmp/err7"
status=$?
if [ "$status" -ne 1 ]; then
  fail "symlinked config exited $status, want 1"
fi
if [ -f "$args" ]; then
  fail "bbot ran with a symlinked config"
fi
if [ "$(cat "$tmp/shared.yml")" != "modules:
  http:
    threads: 3" ]; then
  fail "the symlink target was modified"
fi

if [ "$failures" -ne 0 ]; then
  echo "bbot-wrapper tests: $failures FAILED" >&2
  exit 1
fi
echo "bbot-wrapper tests: PASS"
