#!/usr/bin/env python3
"""Local regression test for bbot-cli-options.py.

The wrapper classifies every argument against the exact option table the image
generates with this script, so the generator has to be right without bbot being
importable: it parses bbot's sources statically. This test builds a synthetic bbot
package whose `scanner/preset/args.py` declares long and short options the way bbot
does and checks that:

- every add_argument() option string is collected, from any file;
- argparse's built-in -h/--help are added even though no add_argument declares them;
- a file without add_argument is ignored, and a file that does not parse is skipped;
- the output is sorted, one option per line, so the wrapper can grep it;
- the required set is enforced: if the sources do not declare the options the
  wrapper classifies (--config, -c, the dependency flags, --modules, --targets),
  the script exits 1 instead of printing an incomplete table.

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
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--exclude-cdn", "-ec", action="store_true")
    p.add_argument("--custom-yara-rules", "-cy", action="store_true")
    return p
'''

EXTRA_PY = '''\
def add_helper_options(parser):
    parser.add_argument("--helper-only-option", action="store_true")
'''

BROKEN_PY = "def x(:\n"


def run(generator_env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GENERATOR)],
        capture_output=True,
        text=True,
        env=generator_env,
    )


def build_package(tmpdir: pathlib.Path, with_required: bool = True, broken: bool = False) -> pathlib.Path:
    package = tmpdir / "bbot"
    preset = package / "scanner" / "preset"
    preset.mkdir(parents=True)
    (package / "__init__.py").write_text('__version__ = "3.1.0"\n', encoding="utf-8")
    (package / "scanner" / "__init__.py").write_text("", encoding="utf-8")
    (preset / "__init__.py").write_text("", encoding="utf-8")
    args_source = ARGS_PY
    if not with_required:
        args_source = args_source.replace('    g2.add_argument("--install-all-deps", action="store_true")\n', "")
    (preset / "args.py").write_text(args_source, encoding="utf-8")
    (package / "helpers.py").write_text(EXTRA_PY, encoding="utf-8")
    (package / "no_options.py").write_text("VALUE = 1\n", encoding="utf-8")
    if broken:
        (package / "broken.py").write_text(BROKEN_PY, encoding="utf-8")
    return tmpdir


def env_for(package_root: pathlib.Path) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(package_root)
    return env


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)

        # 1. Full table: every declared option, plus -h/--help, sorted.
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
            "--dry-run",
            "-ec",
            "--exclude-cdn",
            "-cy",
            "--custom-yara-rules",
            "--helper-only-option",
            "-h",
            "--help",
        }
        missing = expected - set(options)
        assert not missing, f"the table is missing {sorted(missing)}"
        assert "VALUE" not in proc.stdout, "a file without add_argument leaked into the table"

        # 2. A source file that does not parse is skipped, not fatal.
        root_broken = build_package(tmpdir / "broken", broken=True)
        proc = run(env_for(root_broken))
        assert proc.returncode == 0, f"an unparsable file must not fail the generator: {proc.stderr}"
        assert "--config" in proc.stdout

        # 3. A missing required option fails the generator instead of printing an
        #    incomplete table: the wrapper would misclassify that flag.
        root_missing = build_package(tmpdir / "missing", with_required=False)
        proc = run(env_for(root_missing))
        assert proc.returncode == 1, f"expected exit 1 for a missing required option, got {proc.returncode}"
        assert "--install-all-deps" in proc.stderr, proc.stderr
        assert proc.stdout.strip() == "", "an incomplete table was printed"

        # 4. bbot not importable at all is an error, not an empty table.
        empty = tmpdir / "empty"
        empty.mkdir()
        proc = run(env_for(empty))
        assert proc.returncode == 1, f"expected exit 1 without bbot, got {proc.returncode}"
        assert "not importable" in proc.stderr, proc.stderr

    print("bbot-cli-options tests: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
