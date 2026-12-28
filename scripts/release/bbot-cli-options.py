#!/usr/bin/env python3
"""Print the exact command-line option table of the installed bbot.

The image's bbot wrapper has to decide, before bbot runs, which arguments are
config options, which are dependency-control flags, and which can be passed
through. For a shell script that is only safe with the *exact* option names:

- bbot's argparse accepts unambiguous abbreviations, so `--in` is
  `--install-all-deps`, `--confi` is `--config` and `--force-` is `--force-deps`.
  A wrapper that compares literal strings misses those spellings, and the ones it
  misses can reach the dependency installer.
- combined short options (`-vc`) and multi-character short options (`-cy`, `-ec`)
  cannot be told apart without the short-option table.

So the wrapper refuses every non-exact spelling and this script generates the
table it needs from the sources installed in the image. Only bbot's main parser
(`bbot/scanner/preset/args.py`, where `create_parser()` declares the CLI) is read:
other files in the package call `add_argument()` for their own tools (for example
`bbot/scripts/` benchmarks), and collecting those would put options in the table
that bbot's CLI does not accept. argparse's built-in -h/--help are added because no
`add_argument()` call declares them.

Any source that does not parse is fatal: a silently skipped file could leave an
option out of the table, and the wrapper would then refuse a real option (or worse,
misclassify one). Run with the bbot venv interpreter:

    /opt/bbot/bin/python bbot-cli-options.py > /opt/bbot-config/bbot-cli-options.txt
"""

import ast
import importlib.util
import pathlib
import sys

# The file that declares bbot's CLI parser, relative to the bbot package.
PARSER_SOURCES = (pathlib.Path("scanner") / "preset" / "args.py",)

# argparse adds these itself, so they are not in any add_argument() call.
BUILTIN = ("-h", "--help")

# Options the image itself passes or that the wrapper classifies. If one of them is
# missing, the extraction is wrong or this bbot version changed its CLI, and the
# build must stop instead of shipping a wrapper that cannot classify it. --no-color
# is in this list because both strict dry-runs pass it.
REQUIRED = (
    "-c",
    "--config",
    "-t",
    "--targets",
    "-m",
    "--modules",
    "-v",
    "--no-color",
    "--dry-run",
    "--no-deps",
    "--force-deps",
    "--retry-deps",
    "--ignore-failed-deps",
    "--install-all-deps",
    "-y",
    "--name",
    "-om",
)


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
    for relative in PARSER_SOURCES:
        path = root / relative
        if not path.is_file():
            fail(f"bbot's CLI parser {path} is missing; the wrapper cannot build an option table")
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            fail(f"cannot read {path}: {exc}")
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError as exc:
            fail(f"cannot parse {path}: {exc}")
        found = option_strings(tree)
        if not found:
            fail(f"no add_argument() option string found in {path}")
        options.update(found)
    missing = [option for option in REQUIRED if option not in options]
    if missing:
        fail(
            "the installed bbot's main parser does not declare these options, so the "
            "wrapper cannot classify them: " + ", ".join(missing)
        )
    print("\n".join(sorted(options)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
