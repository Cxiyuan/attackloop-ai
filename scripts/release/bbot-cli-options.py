#!/usr/bin/env python3
"""Print the exact command-line option table of the installed bbot.

The image's bbot wrapper has to decide, before bbot runs, which arguments are
config options, which are dependency-control flags, and which can be passed
through. For a shell script that is only safe with the *exact* option names:

- bbot's argparse accepts unambiguous abbreviations, so `--in` is
  `--install-all-deps`, `--confi` is `--config` and `--force-` is `--force-deps`.
  A wrapper that compares literal strings misses those spellings, and the ones it
  misses can re-enable the dependency installer.
- combined short options (`-vc`) and multi-character short options (`-cy`, `-ec`)
  cannot be told apart without the short-option table.

So the wrapper refuses every non-exact spelling and this script generates the
table it needs from the sources that is actually installed in the image. It parses
the AST of bbot's own files instead of importing them, so it cannot run module
code, and it collects add_argument() option strings from every file that has one
(over-collecting a name only makes the wrapper accept a real option; the exact
names are what matter). argparse's built-in -h/--help are added explicitly because
they never appear in an add_argument call.

Run with the bbot venv interpreter:

    /opt/bbot/bin/python bbot-cli-options.py > /opt/bbot-deps/config/bbot-cli-options.txt
"""

import ast
import importlib.util
import pathlib
import sys

# The wrapper's logic depends on these; if the extraction misses one, the table is
# wrong and the build must stop rather than ship a wrapper that cannot classify it.
REQUIRED = (
    "-c",
    "--config",
    "--modules",
    "--targets",
    "--no-deps",
    "--force-deps",
    "--retry-deps",
    "--ignore-failed-deps",
    "--install-all-deps",
)
# argparse adds these itself, so they are not in any add_argument() call.
BUILTIN = ("-h", "--help")


def fail(message: str) -> "NoReturn":
    print(f"bbot-cli-options: {message}", file=sys.stderr)
    raise SystemExit(1)


def bbot_package_dir() -> pathlib.Path:
    spec = importlib.util.find_spec("bbot")
    if spec is None or spec.origin is None:
        fail("bbot is not importable from this interpreter")
    return pathlib.Path(spec.origin).parent


def option_strings(tree: ast.AST) -> set:
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "add_argument":
            continue
        for arg in node.args:
            if not isinstance(arg, ast.Constant) or not isinstance(arg.value, str):
                continue
            if arg.value.startswith("-") and len(arg.value) > 1:
                found.add(arg.value)
    return found


def main() -> int:
    root = bbot_package_dir()
    options = set(BUILTIN)
    files = 0
    for path in sorted(root.rglob("*.py")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            fail(f"cannot read {path}: {exc}")
        if "add_argument" not in text:
            continue
        files += 1
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError:
            continue
        options.update(option_strings(tree))
    if files == 0:
        fail(f"no add_argument() call found under {root}; the option table would be empty")
    missing = [option for option in REQUIRED if option not in options]
    if missing:
        fail(
            "the installed bbot does not declare these options, so the wrapper cannot "
            f"classify them: {', '.join(missing)}"
        )
    print("\n".join(sorted(options)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
