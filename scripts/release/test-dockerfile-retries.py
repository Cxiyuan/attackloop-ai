#!/usr/bin/env python3
"""Local regression test for the bounded, retried network steps in the web stage.

The main Dockerfile wraps `npm ci` and `npm run build:static` in `timeout(1)` and
retries each once after cleaning its state, because a release run once sat in
`npm ci` for 75 minutes. Those RUN bodies are ordinary shell, so this test extracts
them from the Dockerfile, runs them with a fake `npm` and a `timeout` shim, and
checks:

- a step that fails once succeeds on the second attempt;
- a step that always fails exits non-zero after exactly two attempts (nothing is
  skipped or ignored);
- `npm ci` removes node_modules before the retry;
- the `build:static` retry keeps `.next/cache` (it is a cache mount; deleting it is
  EBUSY and the retry would never run) and removes the rest of `.next` and `out`;
- both bodies still carry the timeout/retry/fetch settings, so a future edit cannot
  silently drop them.

It also checks that the other images built by the release matrix bound their network
steps: apt-get, pip/npm installs and curl downloads in Dockerfile.worker, .runner,
.mcp-rea, .egress-proxy and .jepa carry a timeout and curl max-time.

Run with any Python 3 (no docker needed):

    python scripts/release/test-dockerfile-retries.py
"""

import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "Dockerfile"

TIMEOUT_SHIM = """#!/bin/sh
# Stand-in for GNU timeout: drop the flags and the duration, run the command.
while [ "$1" = "-k" ]; do shift 2; done
shift
exec "$@"
"""

NPM_SHIM = """#!/bin/sh
count_file="$FAKE_NPM_COUNT"
attempt=$(cat "$count_file" 2>/dev/null || echo 0)
attempt=$((attempt + 1))
echo "$attempt" > "$count_file"

case "$1" in
  ci)
    if [ -d node_modules ]; then at_entry=yes; else at_entry=no; fi
    echo "ci attempt=$attempt node_modules_at_entry=$at_entry" >> "$FAKE_NPM_LOG"
    mkdir -p node_modules/.bin
    ;;
  run)
    if [ -e .next/cache/keep ]; then at_entry=yes; else at_entry=no; fi
    if [ -e .next/BUILD_ID ]; then stale=yes; else stale=no; fi
    echo "build attempt=$attempt next_cache_at_entry=$at_entry stale_build=$stale" >> "$FAKE_NPM_LOG"
    mkdir -p .next/cache out
    echo keep > .next/cache/keep
    echo stale > .next/BUILD_ID
    echo page > out/index.html
    ;;
esac

if [ "$attempt" -le "$FAKE_NPM_FAIL_TIMES" ]; then
  echo "fake npm: failing attempt $attempt" >&2
  exit 9
fi
exit 0
"""


def extract_run_bodies(text: str) -> dict:
    """The shell bodies of the two cache-mounted web-stage RUN steps."""
    bodies = {}
    pattern = re.compile(
        r"^RUN (--mount=type=cache,target=(/root/\.npm|/src/web/\.next/cache) set -eux; \\\n(?:.*\\\n)*.*)$",
        re.M,
    )
    for match in pattern.finditer(text):
        body = match.group(1).split(" ", 1)[1]
        # Neutralise the root-only log cleanup so the body runs as the test user.
        body = body.replace("/root/.npm/_logs", "npm-logs")
        bodies["npm-ci" if match.group(2) == "/root/.npm" else "build-static"] = body.replace("\\\n", "")
    return bodies


def all_run_bodies(text: str):
    """Yield the shell body of every RUN instruction in a Dockerfile."""
    lines = text.splitlines()
    instructions, current = [], None
    for line in lines:
        if current is None:
            if re.match(r"^[A-Z]+ ", line):
                current = [line]
            else:
                continue
        else:
            current.append(line)
        if not current[-1].rstrip().endswith("\\"):
            instructions.append("\n".join(current))
            current = None
    if current:
        instructions.append("\n".join(current))
    for instruction in instructions:
        if not instruction.startswith("RUN "):
            continue
        body = instruction[4:]
        while body.startswith("--"):
            if " " not in body:
                body = ""
                break
            body = body.split(" ", 1)[1]
        yield body.replace("\\\n", "")


def run_body(name: str, body: str, tmpdir: pathlib.Path, fail_times: int):
    work = tmpdir / name
    subprocess.run(["rm", "-rf", str(work)])
    work.mkdir(parents=True)
    env = dict(os.environ)
    env["PATH"] = str(tmpdir / "bin") + os.pathsep + env["PATH"]
    env["FAKE_NPM_COUNT"] = str(work / "count")
    env["FAKE_NPM_LOG"] = str(work / "log")
    env["FAKE_NPM_FAIL_TIMES"] = str(fail_times)
    proc = subprocess.run(["sh", "-c", body], cwd=work, env=env, capture_output=True, text=True)
    count = int((work / "count").read_text().strip()) if (work / "count").exists() else 0
    log = (work / "log").read_text() if (work / "log").exists() else ""
    return proc, count, log


def main() -> int:
    text = DOCKERFILE.read_text()
    bodies = extract_run_bodies(text)
    assert set(bodies) == {"npm-ci", "build-static"}, f"could not extract both web RUN bodies: {sorted(bodies)}"

    assert "timeout -k 30 900 npm ci" in bodies["npm-ci"], "npm ci is no longer bounded by timeout"
    assert "--fetch-retries=5" in bodies["npm-ci"], "npm ci lost its fetch retries"
    assert "--fetch-retry-mintimeout=10000" in bodies["npm-ci"], "npm ci lost its retry backoff"
    assert "--fetch-timeout=120000" in bodies["npm-ci"], "npm ci lost its per-request timeout"
    assert "rm -rf node_modules" in bodies["npm-ci"], "npm ci retry no longer cleans node_modules"
    assert "timeout -k 60 1800 npm run build:static" in bodies["build-static"], "build:static is no longer bounded"
    assert "! -name cache" in bodies["build-static"], (
        "the build:static retry must keep .next/cache (a cache mount); "
        "delete only the rest of .next"
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)
        (tmpdir / "bin").mkdir()
        for name, content in (("timeout", TIMEOUT_SHIM), ("npm", NPM_SHIM)):
            path = tmpdir / "bin" / name
            path.write_text(content, encoding="utf-8")
            path.chmod(0o755)

        # 1. npm ci: one failure, success on the second attempt, node_modules
        #    removed in between.
        proc, count, log = run_body("npm-ci-flaky", bodies["npm-ci"], tmpdir, 1)
        assert proc.returncode == 0, f"flaky npm ci failed: {proc.stdout} {proc.stderr}"
        assert count == 2, f"expected 2 attempts, got {count}"
        assert "ci attempt=2 node_modules_at_entry=no" in log, f"node_modules was not cleaned: {log}"

        # 2. npm ci: always failing exits non-zero after exactly two attempts.
        proc, count, log = run_body("npm-ci-broken", bodies["npm-ci"], tmpdir, 99)
        assert proc.returncode != 0, "an always-failing npm ci must fail the build"
        assert count == 2, f"expected exactly 2 attempts, got {count}"

        # 3. build:static: one failure, success on the second attempt, and the
        #    cache mount survives the cleanup while the stale outputs do not.
        proc, count, log = run_body("build-flaky", bodies["build-static"], tmpdir, 1)
        assert proc.returncode == 0, f"flaky build:static failed: {proc.stdout} {proc.stderr}"
        assert count == 2, f"expected 2 attempts, got {count}"
        assert "build attempt=2 next_cache_at_entry=yes" in log, (
            f"the retry removed .next/cache (EBUSY in the real build): {log}"
        )
        assert "build attempt=2 next_cache_at_entry=yes stale_build=no" in log, f"the retry kept .next/BUILD_ID: {log}"

        # 4. build:static: always failing exits non-zero after exactly two attempts.
        proc, count, log = run_body("build-broken", bodies["build-static"], tmpdir, 99)
        assert proc.returncode != 0, "an always-failing build:static must fail the build"
        assert count == 2, f"expected exactly 2 attempts, got {count}"

    # 5. The other images in the release matrix bound their network steps too.
    checks = {
        "Dockerfile.worker": [
            "timeout -k 30 600 apt-get update",
            "timeout -k 30 1800 apt-get install",
            "timeout -k 30 1800 pip3 install",
            "--connect-timeout 30 --max-time 900",
        ],
        "Dockerfile.runner": ["timeout -k 30 600 apt-get update", "timeout -k 30 1800 apt-get install"],
        "Dockerfile.egress-proxy": ["timeout -k 30 600 apt-get update", "timeout -k 30 1800 apt-get install"],
        "Dockerfile.mcp-rea": [
            "timeout -k 30 600 apt-get update",
            "timeout -k 30 1800 apt-get install",
            "timeout -k 30 900 npm ci",
            "--connect-timeout 30 --max-time 900",
        ],
        "Dockerfile.jepa": ["timeout -k 30 3600 pip install"],
    }
    problems = []
    for name, needles in checks.items():
        body = (ROOT / name).read_text()
        for needle in needles:
            if needle not in body:
                problems.append(f"{name}: missing {needle!r}")
    assert not problems, "unbounded network steps:\n" + "\n".join(problems)

    # 6. No network step in those files is left without a timeout/curl bound.
    for name in ("Dockerfile.worker", "Dockerfile.runner", "Dockerfile.egress-proxy", "Dockerfile.mcp-rea"):
        for line in (ROOT / name).read_text().splitlines():
            stripped = line.strip()
            if "curl -" in stripped:
                assert "--max-time" in stripped, f"{name}: curl without --max-time: {stripped}"
            if stripped.startswith("apt-get update") or stripped.startswith("apt-get install"):
                assert "timeout" in stripped, f"{name}: apt-get without timeout: {stripped}"
            if "npm ci" in stripped and not stripped.startswith("#"):
                assert "timeout" in stripped, f"{name}: npm ci without timeout: {stripped}"

    # 7. Every RUN that installs or purges packages must delete ldconfig's
    #    readdir-ordered cache after its last apt-get call: repro-debug found
    #    /var/cache/ldconfig/aux-cache as the only differing file between two image
    #    builds (same entries and size, different bytes).
    apt_files = (
        "Dockerfile",
        "Dockerfile.worker",
        "Dockerfile.runner",
        "Dockerfile.mcp-rea",
        "Dockerfile.egress-proxy",
    )
    marker = "rm -f /var/cache/ldconfig/aux-cache"
    problems = []
    apt_runs = 0
    for name in apt_files:
        text = (ROOT / name).read_text()
        for index, body in enumerate(all_run_bodies(text), 1):
            if "apt-get install" not in body and "apt-get purge" not in body:
                continue
            apt_runs += 1
            last_apt = max(body.rfind("apt-get install"), body.rfind("apt-get purge"))
            position = body.rfind(marker)
            if position < 0:
                problems.append(f"{name} RUN #{index}: does not delete /var/cache/ldconfig/aux-cache")
            elif position < last_apt:
                problems.append(
                    f"{name} RUN #{index}: deletes /var/cache/ldconfig/aux-cache before its apt-get call"
                )
    assert not problems, "readdir-ordered ldconfig cache not cleaned:\n" + "\n".join(problems)
    assert apt_runs >= 8, f"expected at least 8 apt RUNs to check, found {apt_runs}"

    # 8. The stage that installs the fonts-* packages also clears fontconfig's
    #    mtime-embedding cache files, keeping the directory itself.
    font_runs = 0
    for index, body in enumerate(all_run_bodies((ROOT / "Dockerfile").read_text()), 1):
        if "fonts-" not in body:
            continue
        font_runs += 1
        assert "rm -rf /var/cache/fontconfig/*" in body, (
            f"Dockerfile RUN #{index} installs fonts-* but does not clear /var/cache/fontconfig/*"
        )
        assert "rm -rf /var/cache/fontconfig\n" not in body, (
            f"Dockerfile RUN #{index} removes the /var/cache/fontconfig directory instead of its contents"
        )
    assert font_runs >= 1, "no RUN installing fonts-* was found"

    print("dockerfile-retries tests: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
