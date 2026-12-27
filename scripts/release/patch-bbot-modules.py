#!/usr/bin/env python3
"""Apply the image's offline-data patches to the installed bbot 3.1.0 modules.

Two bbot modules fetch data at setup time from mutable upstream URLs:

- nuclei runs ``nuclei -update-templates`` on its first setup, which downloads the
  latest templates. The image bakes a pinned template tree instead; the patch
  makes setup reuse it when it is already populated.
- retirejs downloads ``repository/jsrepository-v4.json`` from retire.js master at
  every setup. The patch reads the baked, commit-pinned copy.

Each patch is applied only after the expected bbot 3.1.0 source text is found, and
the patched file must compile. A bbot upgrade that changes either source fails the
build instead of silently restoring the downloads.

Run with the bbot venv interpreter.
"""

import importlib.util
import pathlib
import sys

NUCLEI_OLD = "if not uncontended and self._templates_installed():"
NUCLEI_NEW = "if self._templates_installed():"

RETIRE_OLD = '''        self.repofile = await self.helpers.download(
            "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json", cache_hrs=24
        )
        if not self.repofile:
            return False, "failed to download retire.js repository file"
        return True'''

RETIRE_NEW = '''        self.repofile = Path("/opt/bbot-deps/data/retire/jsrepository-v4.json")
        if not self.repofile.is_file():
            return False, "retire.js repository file is missing from the image"
        return True'''

RETIRE_IMPORT_OLD = "import json\n"
RETIRE_IMPORT_NEW = "import json\nfrom pathlib import Path\n"


def modules_dir() -> pathlib.Path:
    spec = importlib.util.find_spec("bbot")
    if spec is None or spec.origin is None:
        raise SystemExit("bbot is not importable from this interpreter")
    return pathlib.Path(spec.origin).parent / "modules"


def patch(path: pathlib.Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise SystemExit(f"{label}: expected bbot 3.1.0 source not found in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    if new not in path.read_text(encoding="utf-8"):
        raise SystemExit(f"{label}: patch did not apply to {path}")
    # Validate syntax without writing bytecode.
    compile(path.read_text(encoding="utf-8"), str(path), "exec")
    print(f"patched {label}: {path}")


def main() -> int:
    root = modules_dir()
    nuclei = root / "nuclei.py"
    patch(nuclei, NUCLEI_OLD, NUCLEI_NEW, "nuclei template reuse")

    retirejs = root / "retirejs.py"
    if RETIRE_IMPORT_NEW not in retirejs.read_text(encoding="utf-8"):
        patch(retirejs, RETIRE_IMPORT_OLD, RETIRE_IMPORT_NEW, "retirejs pathlib import")
    patch(retirejs, RETIRE_OLD, RETIRE_NEW, "retirejs local repository")
    return 0


if __name__ == "__main__":
    sys.exit(main())
