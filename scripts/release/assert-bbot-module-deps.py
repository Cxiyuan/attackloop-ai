#!/usr/bin/env python3
"""Assert that every bbot module's pip dependencies are installed in this venv.

Reads the same AST metadata ``bbot --install-all-deps`` reads (the ``deps_pip``
lists of the scan and output modules) and checks each requirement against the
interpreter's installed distributions. ``deps_pip_constraints`` entries are also
parsed; when the constrained package is installed, its version must satisfy the
constraint. A constraint that names a package that is not installed is skipped,
because a constraint alone does not install anything (bbot 3.1.0 declares none).

Boundary: this verifies the Python dependency layer only. Apt/common/ansible
tools and the baked module data are covered by the Dockerfile's strict dry-run,
which also fails on setup errors and missing modules. This script installs
nothing: it proves that the locks covered the module closure when the image was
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


def module_attribute(root: pathlib.Path, attribute: str):
    """Yield (module file, entry string) for a list attribute of every module.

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
                if not any(isinstance(t, ast.Name) and t.id == attribute for t in stmt.targets):
                    continue
                for elt in stmt.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        yield path.name, elt.value


def check_requirements(root: pathlib.Path, attribute: str, problems: list[str]) -> int:
    checked = 0
    for module, spec in module_attribute(root, attribute):
        try:
            req = Requirement(spec)
        except Exception as exc:  # noqa: BLE001 - report any unparseable spec
            problems.append(f"{module}: cannot parse {attribute} {spec!r}: {exc}")
            continue
        if req.marker is not None and not req.marker.evaluate():
            continue
        checked += 1
        try:
            installed = version(req.name)
        except PackageNotFoundError:
            if attribute == "deps_pip_constraints":
                continue  # a constraint does not install its package by itself
            problems.append(f"{module}: {spec} is not installed")
            continue
        if not req.specifier.contains(installed, prereleases=True):
            problems.append(f"{module}: {spec} but {req.name}=={installed} is installed")
    return checked


def main() -> int:
    problems: list[str] = []
    root = module_dir()
    checked = check_requirements(root, "deps_pip", problems)
    checked += check_requirements(root, "deps_pip_constraints", problems)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"bbot module pip deps satisfied ({checked} requirements and constraints)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
