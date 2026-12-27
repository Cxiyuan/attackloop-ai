#!/bin/sh
# Local regression test for scripts/release/bbot-wrapper.sh (the image's
# /usr/local/bin/bbot). It builds a throwaway /opt-like layout, points a copy of
# the wrapper at it, and checks the behaviour the image relies on:
#
#  - the image module config is merged into $HOME/.config/bbot/bbot.yml and handed
#    to bbot, with operator keys preserved;
#  - --no-deps is always passed exactly once and `deps.behavior=disable` is the last
#    config value, so it wins over every file/preset/earlier config source;
#  - every argument is classified against the exact option table: dependency flags
#    and every spelling argparse would resolve to them (--in, --force-, ...), config
#    abbreviations (--confi), combined short options (-vc) and unknown options are
#    refused with exit 2 and bbot is not run;
#  - config values survive in order in one group, and values that could inject argv
#    (newline, control characters, empty) are refused;
#  - HOME unset/empty/unwritable, a missing option table, a missing image config, a
#    failed merge and a symlinked user config all exit 1 and never run bbot;
#  - BBOT_TESTING, BBOT_TEST_CONFIG_DIR and an inherited BBOT_SHARED_DEPS_DIR never
#    reach bbot.
#
# POSIX sh with a Python that has PyYAML (the image venv or the CI interpreter):
#
#   PYTHON=/opt/bbot/bin/python sh scripts/release/test-bbot-wrapper.sh
#   PYTHON=python sh scripts/release/test-bbot-wrapper.sh
set -u

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
wrapper_src="$here/bbot-wrapper.sh"
merge_src="$here/merge-bbot-config.py"
image_config_src="$repo/deploy/bbot/bbot.yml"
python=${PYTHON:-python3}

# Not a skip: the merger needs PyYAML, every place that runs this test (the image
# venv, the CI release-scripts job) has the locked PyYAML, and a green "SKIP"
# would hide a wrapper that cannot merge at all.
if ! "$python" -c 'import yaml' >/dev/null 2>&1; then
  echo "FAIL: $python has no PyYAML; set PYTHON= to an interpreter with PyYAML (image: /opt/bbot/bin/python)" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'chmod -R u+rwX "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT HUP INT TERM
failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# The wrapper classifies arguments against the table the image generates with
# scripts/release/bbot-cli-options.py (bbot-cli-options.txt). This is that table as
# extracted from bbot 2.8.4 by that script; it only has to contain the options the
# test exercises plus the real ones the image passes.
mkdir -p "$tmp/deps/config" "$tmp/bin"
cat > "$tmp/deps/config/bbot-cli-options.txt" <<'OPTIONS'
--allow-deadly
--blacklist
--brief
--config
--custom-cookies
--custom-headers
--debug
--dry-run
--event-types
--exclude-cdn
--exclude-modules
--fast-mode
--flags
--force
--force-deps
--help
--ignore-failed-deps
--install-all-deps
--json
--modules
--name
--no-deps
--output-dir
--preset
--proxy
--require-flags
--retry-deps
--silent
--strict-scope
--targets
--user-agent
--verbose
--version
--whitelist
--yes
-C
-H
-b
-c
-cy
-d
-ec
-f
-h
-j
-l
-lp
-m
-n
-o
-p
-rf
-s
-t
-v
-w
-y
OPTIONS
cp "$image_config_src" "$tmp/deps/config/bbot.yml"
cp "$merge_src" "$tmp/deps/config/merge-bbot-config.py"
cat > "$tmp/bin/bbot" <<'STUB'
#!/bin/sh
printf '%s\n' "$@" > "$BBOT_STUB_ARGS"
{
  printf 'BBOT_TESTING=%s\n' "${BBOT_TESTING-unset}"
  printf 'BBOT_TEST_CONFIG_DIR=%s\n' "${BBOT_TEST_CONFIG_DIR-unset}"
  printf 'BBOT_SHARED_DEPS_DIR=%s\n' "${BBOT_SHARED_DEPS_DIR-unset}"
} > "$BBOT_STUB_ENV"
echo "bbot-stub: $*"
STUB
chmod 0755 "$tmp/bin/bbot"
sed -e "s|/opt/bbot-deps|$tmp/deps|g" \
    -e "s|/opt/bbot/bin/python|$python|g" \
    -e "s|exec /opt/bbot/bin/bbot|exec $tmp/bin/bbot|g" \
    "$wrapper_src" > "$tmp/wrapper.sh"
chmod 0755 "$tmp/wrapper.sh"
args="$tmp/args"
envs="$tmp/envs"
BBOT_STUB_ARGS="$args"
BBOT_STUB_ENV="$envs"
export BBOT_STUB_ARGS BBOT_STUB_ENV

run_wrapper() {
  home=$1
  shift
  rm -f "$args" "$envs"
  HOME="$home" "$tmp/wrapper.sh" "$@"
}

# The recorded bbot arguments on one line.
arg_line() {
  tr '\n' ' ' < "$args" 2>/dev/null | sed -e 's/ $//'
}

# The forced tail must be exactly --no-deps --config deps.behavior=disable.
expect_tail() {
  label=$1
  if [ ! -f "$args" ]; then
    fail "$label: bbot was not run"
    return
  fi
  tail=$(tail -n 3 "$args" | tr '\n' ' ' | sed -e 's/ $//')
  if [ "$tail" != "--no-deps --config deps.behavior=disable" ]; then
    fail "$label: tail is '$tail', want '--no-deps --config deps.behavior=disable' (args: $(arg_line))"
  fi
  if [ "$(grep -c '^--no-deps$' "$args")" -ne 1 ]; then
    fail "$label: expected exactly one --no-deps (args: $(arg_line))"
  fi
  if [ "$(grep -c '^deps.behavior=disable$' "$args")" -ne 1 ]; then
    fail "$label: expected exactly one deps.behavior=disable (args: $(arg_line))"
  fi
}

# A refused command line must exit 2, run nothing, and say why.
expect_refused() {
  label=$1
  shift
  rm -f "$args"
  HOME="$home" "$tmp/wrapper.sh" "$@" >"$tmp/out" 2>"$tmp/err"
  status=$?
  if [ "$status" -ne 2 ]; then
    fail "$label exited $status, want 2 ($(cat "$tmp/err"))"
  fi
  if [ -f "$args" ]; then
    fail "$label still ran bbot"
  fi
  if ! grep -q "bbot: refusing" "$tmp/err"; then
    fail "$label did not print a refusal on stderr ($(cat "$tmp/err"))"
  fi
}

# 1. Fresh HOME: merge happens, the forced tail is added.
home="$tmp/home-fresh"
mkdir -p "$home"
if ! run_wrapper "$home" --targets example.com -m sslcert >"$tmp/out" 2>"$tmp/err"; then
  fail "fresh HOME run exited non-zero ($(cat "$tmp/err"))"
fi
if [ ! -f "$home/.config/bbot/bbot.yml" ]; then
  fail "the wrapper did not create $home/.config/bbot/bbot.yml"
elif ! head -n 1 "$home/.config/bbot/bbot.yml" | grep -qx '# artex-bbot-config-v2'; then
  fail "the merged config does not start with the version marker"
elif ! grep -q '/opt/bbot-deps/data/seclists/snmp-communities.txt' "$home/.config/bbot/bbot.yml"; then
  fail "the merged config does not carry the image medusa wordlist path"
fi
if [ "$(arg_line)" != "--targets example.com -m sslcert --no-deps --config deps.behavior=disable" ]; then
  fail "unexpected bbot arguments: $(arg_line)"
fi
expect_tail "fresh HOME"

# 2. An explicit --no-deps / --ignore-failed-deps is dropped, never duplicated:
#    both are mutually exclusive with the --no-deps the wrapper adds.
run_wrapper "$home" -t example.com --no-deps >"$tmp/out" 2>"$tmp/err" \
  || fail "explicit --no-deps run exited non-zero ($(cat "$tmp/err"))"
expect_tail "explicit --no-deps"
run_wrapper "$home" -t example.com --ignore-failed-deps >"$tmp/out" 2>"$tmp/err" \
  || fail "--ignore-failed-deps run exited non-zero ($(cat "$tmp/err"))"
if grep -qx -- '--ignore-failed-deps' "$args"; then
  fail "--ignore-failed-deps reached bbot next to --no-deps (args: $(arg_line))"
fi
expect_tail "ignore-failed-deps"

# 3. --force is a real bbot flag (no dependency install) and stays allowed.
run_wrapper "$home" -t example.com --force >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 0 ]; then
  fail "--force was refused or failed (exit $status: $(cat "$tmp/err"))"
elif ! grep -qx -- '--force' "$args"; then
  fail "--force did not reach bbot (args: $(arg_line))"
fi

# 4. Dependency-control flags and every spelling argparse would resolve to them.
#    The table has no entry for them, so the exact names are refused by the
#    dependency rule and the abbreviations by the unknown-option rule; both exit 2.
for flag in --install-all-deps --force-deps --retry-deps; do
  expect_refused "$flag" -t example.com "$flag"
done
for flag in --in --ins --inst --insta --instal --install --install-all \
            --force- --force-d --force-de --ret --retr --retry --i; do
  expect_refused "$flag (abbreviation)" -t example.com "$flag"
done

# 5. Config spellings the wrapper cannot classify are refused, not silently
#    dropped: bbot would accept --confi/--con/--co as --config, and -vc as -v -c.
for flag in --confi --conf --con --co --no -vc -vcy; do
  expect_refused "$flag" -t example.com "$flag"
done

# 6. Unknown long options are refused rather than passed through, and so is `--`:
#    the forced tail is appended after the last argument, which `--` would turn
#    into positional arguments.
expect_refused "--bogus" -t example.com --bogus
expect_refused "--" -t example.com --
expect_refused "-- (before a value)" -t example.com -- sslcert

# 7. deps.* cannot be set through any config spelling.
expect_refused "-c deps.behavior=force_install" -t example.com -c deps.behavior=force_install
expect_refused "--config=deps.behavior=force_install" -t example.com --config=deps.behavior=force_install
expect_refused "--config deps={behavior: force_install}" -t example.com --config 'deps={behavior: force_install}'
expect_refused "-c deps" -t example.com -c deps
expect_refused "-c modules.a.b=1 deps.behavior=force_install" \
  -t example.com -c modules.a.b=1 deps.behavior=force_install

# 8. Config values that could inject argv are refused (B2): the wrapper re-emits
#    them one per argument, so a newline would become extra bbot flags.
newline_value=$(printf 'modules.foo=x\n--in\n--name')
expect_refused "newline config value" -t example.com --config "$newline_value"
tab_value=$(printf 'modules.foo=a\tb')
expect_refused "tab config value" -t example.com --config "$tab_value"
cr_value=$(printf 'modules.foo=a\rb')
expect_refused "carriage-return config value" -t example.com --config "$cr_value"
expect_refused "empty config value" -t example.com -c ""

# 9. An explicit deps.behavior=disable is accepted and not duplicated.
run_wrapper "$home" -t example.com -c deps.behavior=disable >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 0 ]; then
  fail "explicit deps.behavior=disable exited $status ($(cat "$tmp/err"))"
fi
expect_tail "explicit deps.behavior=disable"

# 10. Operator config values survive, in order, in one group; attached forms and a
#     second --config occurrence included.
run_wrapper "$home" -t example.com \
  -c modules.shodan.api_key=abcd modules.web.http_proxy=http://127.0.0.1:8080 \
  --config modules.nuclei.templates=/opt/nuclei-templates >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 0 ]; then
  fail "config passthrough exited $status ($(cat "$tmp/err"))"
fi
expected_group="--no-deps --config modules.shodan.api_key=abcd modules.web.http_proxy=http://127.0.0.1:8080 modules.nuclei.templates=/opt/nuclei-templates deps.behavior=disable"
group=$(sed -n '/^--no-deps$/,$p' "$args" 2>/dev/null | tr '\n' ' ' | sed -e 's/ $//')
if [ "$group" != "$expected_group" ]; then
  fail "config group is '$group', want '$expected_group'"
fi
if [ "$(tail -n 1 "$args")" != "deps.behavior=disable" ]; then
  fail "config passthrough: the last argument is not the dep override ($(arg_line))"
fi

run_wrapper "$home" -t example.com --config=modules.nuclei.templates=/opt/nuclei-templates \
  -cmodules.shodan.api_key=abcd >"$tmp/out" 2>"$tmp/err" \
  || fail "attached config forms exited non-zero ($(cat "$tmp/err"))"
group=$(sed -n '/^--no-deps$/,$p' "$args" 2>/dev/null | tr '\n' ' ' | sed -e 's/ $//')
if [ "$group" != "--no-deps --config modules.nuclei.templates=/opt/nuclei-templates modules.shodan.api_key=abcd deps.behavior=disable" ]; then
  fail "attached config values are wrong: '$group'"
fi

# 11. Real multi-character short options that are not config stay untouched.
run_wrapper "$home" -t example.com -cy -ec >"$tmp/out" 2>"$tmp/err" \
  || fail "-cy/-ec run exited non-zero ($(cat "$tmp/err"))"
if ! grep -qx -- '-cy' "$args" || ! grep -qx -- '-ec' "$args"; then
  fail "-cy/-ec did not reach bbot (args: $(arg_line))"
fi

# 12. HOME unset or empty is fail-closed: bbot falls back to the real home and
#     would read the upstream module URLs.
for mode in unset empty; do
  rm -f "$args"
  if [ "$mode" = unset ]; then
    env -u HOME BBOT_STUB_ARGS="$args" BBOT_STUB_ENV="$envs" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
  else
    HOME='' BBOT_STUB_ARGS="$args" BBOT_STUB_ENV="$envs" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
  fi
  status=$?
  if [ "$status" -ne 1 ]; then
    fail "HOME $mode exited $status, want 1"
  fi
  if [ -f "$args" ]; then
    fail "bbot ran with HOME $mode"
  fi
  if ! grep -q "HOME is unset or empty" "$tmp/err"; then
    fail "HOME $mode did not print the HOME refusal ($(cat "$tmp/err"))"
  fi
done

# 13. An unwritable HOME is fail-closed (skipped for root, which ignores modes).
if [ "$(id -u)" != "0" ]; then
  readonly_home="$tmp/home-readonly"
  mkdir -p "$readonly_home"
  chmod 0500 "$readonly_home"
  rm -f "$args"
  HOME="$readonly_home" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
  status=$?
  chmod 0700 "$readonly_home"
  if [ "$status" -ne 1 ]; then
    fail "unwritable HOME exited $status, want 1"
  fi
  if [ -f "$args" ]; then
    fail "bbot ran with an unwritable HOME"
  fi
fi

# 14. A missing or empty option table is fail-closed: the wrapper cannot classify
#     the command line without it.
cp "$tmp/deps/config/bbot-cli-options.txt" "$tmp/options.bak"
rm -f "$tmp/deps/config/bbot-cli-options.txt"
rm -f "$args"
HOME="$home" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 1 ]; then
  fail "missing option table exited $status, want 1"
fi
if [ -f "$args" ]; then
  fail "bbot ran without the option table"
fi
if ! grep -q "option table" "$tmp/err"; then
  fail "missing option table did not print an error ($(cat "$tmp/err"))"
fi
: > "$tmp/deps/config/bbot-cli-options.txt"
HOME="$home" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 1 ] || [ -f "$args" ]; then
  fail "empty option table was not fail-closed (exit $status)"
fi
cp "$tmp/options.bak" "$tmp/deps/config/bbot-cli-options.txt"

# 15. Missing image config: fail closed, bbot never runs, no config is written.
home_missing="$tmp/home-missing"
mkdir -p "$home_missing"
mv "$tmp/deps/config/bbot.yml" "$tmp/deps/config/bbot.yml.hidden"
rm -f "$args"
HOME="$home_missing" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 1 ]; then
  fail "missing image config exited $status, want 1"
fi
if [ -f "$args" ]; then
  fail "bbot ran without the image module config"
fi
if ! grep -q "refusing" "$tmp/err"; then
  fail "missing image config did not print a refusal ($(cat "$tmp/err"))"
fi
if [ -e "$home_missing/.config/bbot/bbot.yml" ]; then
  fail "a config was written although the image config was missing"
fi
mv "$tmp/deps/config/bbot.yml.hidden" "$tmp/deps/config/bbot.yml"

# 16. Merge failure (untagged image config): fail closed, bbot never runs.
cp "$tmp/deps/config/bbot.yml" "$tmp/deps/config/bbot.yml.good"
grep -v '^# artex-bbot-config-v2$' "$tmp/deps/config/bbot.yml.good" > "$tmp/deps/config/bbot.yml"
rm -f "$args"
HOME="$home" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 1 ]; then
  fail "failed merge exited $status, want 1"
fi
if [ -f "$args" ]; then
  fail "bbot ran after a failed merge"
fi
if ! grep -q "failed to merge" "$tmp/err"; then
  fail "failed merge did not print an error ($(cat "$tmp/err"))"
fi
mv "$tmp/deps/config/bbot.yml.good" "$tmp/deps/config/bbot.yml"

# 17. Symlinked user config: refused, bbot never runs.
home_link="$tmp/home-symlink"
mkdir -p "$home_link/.config/bbot"
printf 'modules:\n  http:\n    threads: 3\n' > "$tmp/shared.yml"
ln -s "$tmp/shared.yml" "$home_link/.config/bbot/bbot.yml"
rm -f "$args"
HOME="$home_link" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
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

# 18. Operator keys survive the merge: other module settings, a sub-key the image
#     does not own, and a top-level key.
home_old="$tmp/home-existing"
mkdir -p "$home_old/.config/bbot"
cat > "$home_old/.config/bbot/bbot.yml" <<'OLD'
modules:
  http:
    threads: 10
  medusa:
    snmp_wordlist: https://old.invalid/snmp.txt
    concurrency: 9
dns:
  timeout: 7
OLD
run_wrapper "$home_old" -t example.com >"$tmp/out" 2>"$tmp/err" \
  || fail "existing config run exited non-zero ($(cat "$tmp/err"))"
for needle in "threads: 10" "concurrency: 9" "timeout: 7" \
              "snmp_wordlist: /opt/bbot-deps/data/seclists/snmp-communities.txt"; do
  if ! grep -q "$needle" "$home_old/.config/bbot/bbot.yml"; then
    fail "merged existing config lost $needle"
  fi
done
if [ ! -f "$home_old/.config/bbot/bbot.yml.artex-backup" ]; then
  fail "the pre-merge config was not backed up"
fi

# 19. Environment variables bbot reads cannot be redirected: BBOT_TESTING and
#     BBOT_TEST_CONFIG_DIR are dropped, and the deps home is pinned, not inherited.
rm -f "$envs"
BBOT_TESTING=True BBOT_TEST_CONFIG_DIR="$tmp/elsewhere" BBOT_SHARED_DEPS_DIR="$tmp/evil-deps" \
  HOME="$home" "$tmp/wrapper.sh" -t example.com >"$tmp/out" 2>"$tmp/err"
status=$?
if [ "$status" -ne 0 ]; then
  fail "run with redirected env exited $status ($(cat "$tmp/err"))"
fi
if ! grep -qx 'BBOT_TESTING=unset' "$envs" 2>/dev/null; then
  fail "BBOT_TESTING reached bbot: $(cat "$envs" 2>/dev/null)"
fi
if ! grep -qx 'BBOT_TEST_CONFIG_DIR=unset' "$envs" 2>/dev/null; then
  fail "BBOT_TEST_CONFIG_DIR reached bbot: $(cat "$envs" 2>/dev/null)"
fi
if ! grep -qx "BBOT_SHARED_DEPS_DIR=$tmp/deps" "$envs" 2>/dev/null; then
  fail "the deps home was not pinned: $(cat "$envs" 2>/dev/null)"
fi
if [ -e "$tmp/elsewhere" ]; then
  fail "a config directory was created at BBOT_TEST_CONFIG_DIR"
fi

if [ "$failures" -ne 0 ]; then
  echo "bbot-wrapper tests: $failures FAILED" >&2
  exit 1
fi
echo "bbot-wrapper tests: PASS"
