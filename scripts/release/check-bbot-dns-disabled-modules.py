#!/usr/bin/env python3
"""Fail if a requested bbot module watches DNS_NAME while DNS is disabled.

The strict dry-runs deliberately disable DNS in their throwaway config so they do
not need a resolver. bbot 3.1.0's preset.bake() then rejects the preset when any
enabled module watches DNS_NAME:

    dnsresolve is required by these enabled modules but is disabled: ...

This script reads the same AST metadata bbot's module loader reads
(class-level ``watched_events`` lists of the requested modules) and fails the
build before bbot is invoked, so a future module-list edit cannot reintroduce the
combination. portscan is the known DNS_NAME consumer among the bbot-recon tools;
its binary is still asserted by the command -v checks, it is just not part of the
DNS-disabled dry-run. Suite names (lightfuzz) are checked through their suite base
module; a member that watches DNS_NAME is still rejected by bbot's own
preset.bake() when the dry-run runs.

Run with the bbot venv interpreter and a comma-separated module list.
"""

import ast
import importlib.util
import pathlib
import sys


def modules_dir() -> pathlib.Path:
    spec = importlib.util.find_spec("bbot")
    if spec is None or spec.origin is None:
        raise SystemExit("bbot is not importable from this interpreter")
    return pathlib.Path(spec.origin).parent / "modules"


def module_files(root: pathlib.Path, name: str) -> list[pathlib.Path]:
    """Return the source file(s) that define the module, at any package depth."""
    candidates = [
        root / f"{name}.py",
        root / name / f"{name}.py",
        root / name / "__init__.py",
    ]
    found = [path for path in candidates if path.is_file()]
    if found:
        return found
    return sorted(root.rglob(f"{name}.py"))


def watched_events(paths: list[pathlib.Path]) -> set[str]:
    events: set[str] = set()
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            for stmt in node.body:
                if not isinstance(stmt, ast.Assign) or not isinstance(stmt.value, ast.List):
                    continue
                if not any(isinstance(t, ast.Name) and t.id == "watched_events" for t in stmt.targets):
                    continue
                for elt in stmt.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        events.add(elt.value)
    return events


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check-bbot-dns-disabled-modules.py <comma-separated-modules>", file=sys.stderr)
        return 2
    modules = [name for name in sys.argv[1].split(",") if name]
    root = modules_dir()
    problems = []
    for name in modules:
        paths = module_files(root, name)
        if not paths:
            problems.append(f"{name}: module source not found under {root}")
            continue
        events = watched_events(paths)
        if "DNS_NAME" in events:
            problems.append(f"{name}: watches DNS_NAME, incompatible with dns.disable: true")
    if problems:
        print("DNS-disabled dry-run module list is invalid:", file=sys.stderr)
        print("\n".join(problems), file=sys.stderr)
        print("Remove these modules from the dry-run list (or stop disabling DNS).", file=sys.stderr)
        return 1
    print(f"dns-disabled dry-run modules ok: {len(modules)} modules do not watch DNS_NAME")
    return 0


if __name__ == "__main__":
    sys.exit(main())
