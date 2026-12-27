#!/usr/bin/env python3
"""Assert that every bbot module's pip dependencies are installed in this venv.

Reads the same AST metadata ``bbot --install-all-deps`` reads (the ``deps_pip``
lists of the scan and output modules) and checks each requirement against the
interpreter's installed distributions. It installs nothing: it proves that
``requirements-bbot-modules.lock`` covered the module closure when the image was
built, without fetching from an index at build time.

Run it with the bbot venv interpreter:

    /opt/bbot/bin/python assert-bbot-module-deps.py
"""

import ast
import importlib.util
import pathlib
import sys
from importlib.metadata import PackageNotFoundError, version

from packaging.requirements import Requirement


def module_dir() -> pathlib.Path:
    spec = importlib.util.find_spec("bbot")
    if spec is None or spec.origin is None:
        raise SystemExit("bbot is not importable from this interpreter")
    return pathlib.Path(spec.origin).parent / "modules"


def module_deps(root: pathlib.Path):
    """Yield (module file, requirement string) for every deps_pip entry.

    Mirrors the extraction in bbot.core.modules: only class-level assignments of
    list literals on the module classes, and the installer skips internal modules.
    """
    for path in sorted(root.rglob("*.py")):
        if "internal" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            for stmt in node.body:
                if not isinstance(stmt, ast.Assign) or not isinstance(stmt.value, ast.List):
                    continue
                if not any(isinstance(t, ast.Name) and t.id == "deps_pip" for t in stmt.targets):
                    continue
                for elt in stmt.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        yield path.name, elt.value


def main() -> int:
    problems = []
    checked = 0
    for module, spec in module_deps(module_dir()):
        try:
            req = Requirement(spec)
        except Exception as exc:  # noqa: BLE001 - report any unparseable spec
            problems.append(f"{module}: cannot parse deps_pip {spec!r}: {exc}")
            continue
        if req.marker is not None and not req.marker.evaluate():
            continue
        checked += 1
        try:
            installed = version(req.name)
        except PackageNotFoundError:
            problems.append(f"{module}: {spec} is not installed")
            continue
        if not req.specifier.contains(installed, prereleases=True):
            problems.append(f"{module}: {spec} but {req.name}=={installed} is installed")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"bbot module pip deps satisfied ({checked} requirements)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
