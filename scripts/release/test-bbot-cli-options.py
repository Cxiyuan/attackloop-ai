#!/usr/bin/env python3
"""Local regression test for bbot-cli-options.py.

The wrapper classifies every argument against the exact option table the image
generates with this script, so the generator has to be right without bbot being
importable: it parses bbot's main parser source statically. This test builds a
synthetic bbot package and checks that:

- every add_argument() option string of bbot/scanner/preset/args.py is collected,
  long and short, including multi-character short options such as -om;
- argparse's built-in -h/--help are added even though no add_argument declares them;
- options declared elsewhere in the package are NOT collected: bbot's own scripts
  call add_argument() for their own tools, and such a name would put an option in
  the table that bbot's CLI does not accept;
- the output is sorted, one option per line, so the wrapper can grep it;
- the required set (the options the wrapper classifies and the image passes,
  including --no-color) is enforced: if the parser source does not declare one, the
  script exits 1 instead of printing an incomplete table;
- a missing or unparsable parser source is fatal, while unparsable unrelated files
  are irrelevant because they are not read.

Run with any Python 3 (no PyYAML needed):

    python scripts/release/test-bbot-cli-options.py
"""

import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
GENERATOR = ROOT / "scripts" / "release" / "bbot-cli-options.py"

ARGS_PY = '''\
def create_parser():
    p = argparse.ArgumentParser()
    presets = p.add_argument_group(title="Presets")
    presets.add_argument("-p", "--preset", nargs="*", default=[])
    presets.add_argument("-c", "--config", nargs="*", default=[])
    deps = p.add_argument_group(title="Module dependencies")
    g2 = deps.add_mutually_exclusive_group()
    g2.add_argument("--no-deps", action="store_true")
    g2.add_argument("--force-deps", action="store_true")
    g2.add_argument("--retry-deps", action="store_true")
    g2.add_argument("--ignore-failed-deps", action="store_true")
    g2.add_argument("--install-all-deps", action="store_true")
    p.add_argument("-m", "--modules", nargs="+", default=[])
    p.add_argument("-t", "--targets", nargs="+", default=[])
    p.add_argument("-n", "--name")
    p.add_argument("-y", "--yes", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("-om", "--output-modules", nargs="*", default=[])
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--exclude-cdn", "-ec", action="store_true")
    p.add_argument("--custom-yara-rules", "-cy", action="store_true")
    return p
'''

# bbot's own scripts and helpers call add_argument() for their own tools. None of
# these may end up in the table.
BENCHMARK_PY = '''\
import argparse


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base")
    parser.add_argument("--current")
    parser.add_argument("--keep-results", action="store_true")
    return parser
'''

HELPER_PY = '''\
def add_helper_options(parser):
    parser.add_argument("--helper-only-option", action="store_true")
'''

BROKEN_PY = "def x(:\n"


def run(env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GENERATOR)],
        capture_output=True,
        text=True,
        env=env,
    )


def build_package(tmpdir: pathlib.Path, args_py=ARGS_PY, with_args: bool = True) -> pathlib.Path:
    package = tmpdir / "bbot"
    preset = package / "scanner" / "preset"
    scripts = package / "scripts"
    preset.mkdir(parents=True)
    scripts.mkdir(parents=True)
    (package / "__init__.py").write_text('__version__ = "3.1.0"\n', encoding="utf-8")
    (package / "scanner" / "__init__.py").write_text("", encoding="utf-8")
    (preset / "__init__.py").write_text("", encoding="utf-8")
    (scripts / "__init__.py").write_text("", encoding="utf-8")
    if with_args:
        (preset / "args.py").write_text(args_py, encoding="utf-8")
    (scripts / "benchmark_report.py").write_text(BENCHMARK_PY, encoding="utf-8")
    (package / "helpers.py").write_text(HELPER_PY, encoding="utf-8")
    (package / "no_options.py").write_text("VALUE = 1\n", encoding="utf-8")
    return tmpdir


def env_for(package_root: pathlib.Path) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(package_root)
    return env


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)

        # 1. Full table: every option of the main parser, plus -h/--help, sorted,
        #    and nothing from the other files that call add_argument().
        root = build_package(tmpdir / "full")
        proc = run(env_for(root))
        assert proc.returncode == 0, proc.stderr
        options = proc.stdout.splitlines()
        assert options == sorted(options), "the table is not sorted"
        expected = {
            "-c",
            "--config",
            "-p",
            "--preset",
            "--no-deps",
            "--force-deps",
            "--retry-deps",
            "--ignore-failed-deps",
            "--install-all-deps",
            "-m",
            "--modules",
            "-t",
            "--targets",
            "-n",
            "--name",
            "-y",
            "--yes",
            "-v",
            "--verbose",
            "-om",
            "--output-modules",
            "--no-color",
            "--dry-run",
            "-ec",
            "--exclude-cdn",
            "-cy",
            "--custom-yara-rules",
            "-h",
            "--help",
        }
        missing = expected - set(options)
        assert not missing, f"the table is missing {sorted(missing)}"
        for unwanted in ("--base", "--current", "--keep-results", "--helper-only-option"):
            assert unwanted not in options, (
                f"{unwanted} came from a file other than bbot's main parser; "
                "the table must only contain CLI options"
            )

        # 2. An unparsable file outside the main parser is irrelevant: it is never
        #    read, so it cannot fail the generator.
        (root / "bbot" / "broken.py").write_text(BROKEN_PY, encoding="utf-8")
        proc = run(env_for(root))
        assert proc.returncode == 0, f"an unread file must not matter: {proc.stderr}"

        # 3. An unparsable main parser is fatal: a silently skipped file could leave
        #    an option out of the table.
        root_broken = build_package(tmpdir / "broken-parser", args_py=BROKEN_PY)
        proc = run(env_for(root_broken))
        assert proc.returncode == 1, f"expected exit 1 for an unparsable parser, got {proc.returncode}"
        assert "cannot parse" in proc.stderr, proc.stderr
        assert proc.stdout.strip() == "", "an incomplete table was printed"

        # 4. A missing parser source is fatal too.
        root_missing_source = build_package(tmpdir / "missing-parser", with_args=False)
        proc = run(env_for(root_missing_source))
        assert proc.returncode == 1, f"expected exit 1 without the parser source, got {proc.returncode}"
        assert "CLI parser" in proc.stderr, proc.stderr

        # 5. A required option that the parser does not declare fails the generator
        #    instead of printing an incomplete table: the wrapper would misclassify
        #    that flag (--no-color is passed by both strict dry-runs).
        without_no_color = ARGS_PY.replace('    p.add_argument("--no-color", action="store_true")\n', "")
        root_no_color = build_package(tmpdir / "no-color", args_py=without_no_color)
        proc = run(env_for(root_no_color))
        assert proc.returncode == 1, f"expected exit 1 for a missing required option, got {proc.returncode}"
        assert "--no-color" in proc.stderr, proc.stderr
        assert proc.stdout.strip() == "", "an incomplete table was printed"

        # 6. bbot not importable at all is an error, not an empty table.
        empty = tmpdir / "empty"
        empty.mkdir()
        proc = run(env_for(empty))
        assert proc.returncode == 1, f"expected exit 1 without bbot, got {proc.returncode}"
        assert "not importable" in proc.stderr, proc.stderr

    print("bbot-cli-options tests: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
