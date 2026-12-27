#!/usr/bin/env python3
"""Fail if a DNS-disabled bbot dry-run would enable a module that watches DNS_NAME.

The strict dry-runs deliberately disable DNS in their throwaway config so they do
not need a resolver. bbot 3.1.0's preset.bake() then rejects the preset when any
enabled module watches DNS_NAME:

    dnsresolve is required by these enabled modules but is disabled: ...

The error names the modules after the fact, so a broken module list only shows up
as a failed build. This script reads the same AST metadata bbot's module loader
reads (class-level ``watched_events`` lists) plus the config bbot will actually
use, and fails before bbot is invoked.

Both module populations are checked:

- the scan modules passed on the command line (``bbot -m ...``);
- bbot's internal modules, which are enabled by default and are NOT covered by
  ``-m`` at all. speculate/cloudcheck/dnsresolve/aggregate/... live under
  ``bbot/modules/internal``; bbot enables each one unless its top-level config
  key is false, and ``bbot/defaults.yml`` records the shipped defaults
  (``speculate: True``). speculate watches DNS_NAME, which is why the dry-run
  overrides set ``speculate: false`` (deploy/bbot/dry-run-overrides.yml).

The resolver module itself is checked too. bbot's dnsresolve.setup() returns a
soft failure when ``dns.disable`` is true:

    [INFO] Setup soft-failed for dnsresolve: DNS resolution is disabled in the config

check-bbot-dry-run.py rejects any "Setup soft-failed" record, so leaving
``dnsresolve`` enabled fails the build even though nothing needs it. This script
requires it to be off while DNS is disabled, which is only correct because the
same run also proves that no enabled internal or -m module watches DNS_NAME
(bbot's preset.bake() would otherwise demand the resolver).

Suite names (lightfuzz) are checked through their suite base module; a member
that watches DNS_NAME is still rejected by bbot's own preset.bake() when the
dry-run runs. A module whose source cannot be found is an error, not a skip: the
dry-run request and the check would otherwise silently diverge.

Run with the bbot venv interpreter (it needs that venv's PyYAML and bbot tree):

    check-bbot-dns-disabled-modules.py <comma-separated-modules> <config.yml>
"""

import ast
import importlib.util
import pathlib
import sys

import yaml

DNS_EVENT = "DNS_NAME"
# bbot's resolver module: soft-fails its own setup when dns.disable is true.
RESOLVER_MODULE = "dnsresolve"
INTERNAL_DIR = pathlib.Path("modules") / "internal"
# bbot's own internal base class, not a module. Nested packages may legitimately
# contain a module called base, so this only excludes the top-level file.
INTERNAL_BASE = "base"


def fail(message: str) -> "NoReturn":
    print(f"check-bbot-dns-disabled-modules: {message}", file=sys.stderr)
    raise SystemExit(2)


def bbot_package_dir() -> pathlib.Path:
    spec = importlib.util.find_spec("bbot")
    if spec is None or spec.origin is None:
        fail("bbot is not importable from this interpreter")
    return pathlib.Path(spec.origin).parent


def module_files(root: pathlib.Path, name: str) -> list:
    """Return the source file(s) that define the module, at any package depth.

    A module can be a single file, a package (bbot's internal modules and the
    deadly/ subpackage), or a suite directory whose members are separate files
    (lightfuzz). Suite members are included: bbot expands a suite into its members
    and preset.bake() checks every one of them, so a member that watches DNS_NAME
    fails the bake just like the suite module itself would.
    """
    candidates = [
        root / f"{name}.py",
        root / name / f"{name}.py",
        root / name / "__init__.py",
    ]
    found = {path for path in candidates if path.is_file()}
    directory = root / name
    if directory.is_dir():
        found.update(
            path for path in directory.rglob("*.py") if path.name != "__init__.py"
        )
    if found:
        return sorted(found)
    return sorted(root.rglob(f"{name}.py"))


def watched_events(paths: list) -> set:
    events = set()
    for path in paths:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            fail(f"cannot parse module source {path}: {exc}")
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


def internal_module_names(package: pathlib.Path) -> list:
    """Every internal module bbot would load, including nested packages.

    bbot's module loader walks bbot/modules/internal recursively, so the check must
    too: a subpackage module that watches DNS_NAME is enabled by default exactly
    like a top-level one. __init__.py is a package marker and bbot/modules/internal/
    base.py is the shared base class, so neither is a module.
    """
    directory = package / INTERNAL_DIR
    if not directory.is_dir():
        fail(
            f"bbot internal module directory {directory} is missing; this checker reads "
            "bbot/modules/internal to find the default-enabled modules and must be updated "
            "if this bbot version moved them"
        )
    names = set()
    for path in sorted(directory.rglob("*.py")):
        if path.name == "__init__.py":
            continue
        if path.parent == directory and path.stem == INTERNAL_BASE:
            continue
        names.add(path.stem)
    if not names:
        fail(f"no internal module sources found under {directory}")
    return sorted(names)


def default_internal_modules(package: pathlib.Path) -> dict:
    """The shipped defaults for the internal module switches (bbot/defaults.yml)."""
    path = package / "defaults.yml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        fail(f"cannot read {path}: {exc}")
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        fail(f"cannot parse {path}: {exc}")
    if not isinstance(data, dict):
        fail(f"{path} is not a mapping")
    return {key: value for key, value in data.items() if isinstance(value, bool)}


def effective(config: dict, defaults: dict, name: str) -> bool:
    """bbot enables an internal module unless its top-level config key is false."""
    if name in config:
        return bool(config[name])
    return bool(defaults.get(name, True))


def main() -> int:
    if len(sys.argv) != 3:
        print(
            "usage: check-bbot-dns-disabled-modules.py <comma-separated-modules> <config.yml>",
            file=sys.stderr,
        )
        return 2
    modules = [name for name in sys.argv[1].split(",") if name]
    config_path = pathlib.Path(sys.argv[2])
    try:
        config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        fail(f"cannot read {config_path}: {exc}")
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        fail(f"cannot parse {config_path}: {exc}")
    if not isinstance(config, dict):
        fail(f"{config_path} is not a mapping")

    dns = config.get("dns")
    if not isinstance(dns, dict) or dns.get("disable") is not True:
        fail(
            f"{config_path} does not set dns.disable: true; this check only covers the "
            "DNS-disabled dry-run config"
        )

    package = bbot_package_dir()
    modules_root = package / "modules"
    internal_root = package / INTERNAL_DIR
    defaults = default_internal_modules(package)
    internal = internal_module_names(package)

    problems = []
    enabled_internal = []
    for name in internal:
        if not effective(config, defaults, name):
            continue
        enabled_internal.append(name)
        paths = module_files(internal_root, name)
        if not paths:
            problems.append(f"{name} (bbot internal module): source not found under {internal_root}")
            continue
        events = watched_events(paths)
        if DNS_EVENT in events:
            problems.append(
                f"{name} (bbot internal module, enabled by default): watches {DNS_EVENT}, "
                f"incompatible with dns.disable: true; add `{name}: false` to "
                "deploy/bbot/dry-run-overrides.yml"
            )

    if RESOLVER_MODULE in enabled_internal:
        problems.append(
            f"{RESOLVER_MODULE} (bbot internal module): enabled while dns.disable is true; "
            'bbot soft-fails its setup ("DNS resolution is disabled in the config") and '
            "check-bbot-dry-run.py rejects that record; add "
            f"`{RESOLVER_MODULE}: false` to deploy/bbot/dry-run-overrides.yml"
        )

    for name in modules:
        paths = module_files(modules_root, name)
        if not paths:
            problems.append(f"{name} (requested with -m): module source not found under {modules_root}")
            continue
        events = watched_events(paths)
        if DNS_EVENT in events:
            problems.append(
                f"{name} (requested with -m): watches {DNS_EVENT}, incompatible with "
                "dns.disable: true; remove it from the dry-run module list"
            )

    if problems:
        print("the DNS-disabled dry-run config is invalid:", file=sys.stderr)
        print("\n".join(f"  - {problem}" for problem in problems), file=sys.stderr)
        return 1

    print(
        f"dns-disabled dry-run ok: {len(modules)} scan modules and "
        f"{len(enabled_internal)} enabled internal modules ({','.join(enabled_internal)}) "
        f"do not watch {DNS_EVENT}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
