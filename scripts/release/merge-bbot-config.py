#!/usr/bin/env python3
"""Idempotently merge the image's bbot module config into a scan HOME config.

bbot reads ``$HOME/.config/bbot/bbot.yml``; the image ships the module settings
that point medusa/legba at the baked SecLists wordlists and gowitness at the
pinned chromium, and the bbot wrapper runs this script on every invocation so the
executor's HOME gets them too.

Upgrade path: bbot creates the file itself on first run, so "copy only when
missing" would never update an existing deployment. This script instead:

- replaces only ``modules.gowitness``, ``modules.medusa`` and ``modules.legba``
  with the image's values (the keys the image owns);
- preserves every other module and every other top-level user key;
- copies an existing config to ``bbot.yml.artex-backup`` once, before the first
  change (the backup is never overwritten);
- writes ``# artex-bbot-config-v2`` as the first line and skips the write when
  the marker and the three owned module configs already match, so repeated runs
  are byte-for-byte idempotent;
- backs up an unparseable existing config and replaces it with the image config,
  so a broken file cannot keep the baked data paths off.

The file is rewritten from the parsed YAML values, so comments in an existing
config are not carried over (key order is kept); ``bbot.yml.artex-backup`` holds
the original bytes. bbot itself does not read comments, and the image config's own
header is re-emitted from the marker line.

Usage: merge-bbot-config.py <image-config> <user-config>
"""

import os
import shutil
import stat
import sys
import tempfile

import yaml

MARKER_LINE = "# artex-bbot-config-v2"
OWNED_MODULES = ("gowitness", "medusa", "legba")


def load_image(path: str) -> tuple[dict, dict]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if not text.startswith(MARKER_LINE):
        raise SystemExit(f"{path} does not start with the config marker {MARKER_LINE!r}")
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or not isinstance(data.get("modules"), dict):
        raise SystemExit(f"{path} has no modules mapping")
    modules = data["modules"]
    missing = [name for name in OWNED_MODULES if name not in modules]
    if missing:
        raise SystemExit(f"{path} is missing module config for: {', '.join(missing)}")
    return data, modules


def load_user(path: str):
    """Return (mapping or None, raw text). None marks an unparseable config."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        return {}, None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return None, text
    if data is None:
        return {}, text
    if not isinstance(data, dict):
        return None, text
    return data, text


def backup_path(user_path: str) -> str:
    return user_path + ".artex-backup"


def owned_matches(user: dict, image_modules: dict) -> bool:
    modules = user.get("modules")
    if not isinstance(modules, dict):
        return False
    return all(modules.get(name) == image_modules[name] for name in OWNED_MODULES)


def write_config(user_path: str, data: dict) -> None:
    out = MARKER_LINE + "\n" + yaml.safe_dump(data, sort_keys=False)
    directory = os.path.dirname(user_path) or "."
    os.makedirs(directory, exist_ok=True)
    try:
        mode = stat.S_IMODE(os.stat(user_path).st_mode)
    except FileNotFoundError:
        mode = 0o600
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".bbot.yml.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(out)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, user_path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: merge-bbot-config.py <image-config> <user-config>", file=sys.stderr)
        return 2
    image_path, user_path = sys.argv[1], sys.argv[2]
    _image, image_modules = load_image(image_path)
    user, user_text = load_user(user_path)

    if user is not None and user_text is not None and user_text.startswith(MARKER_LINE):
        if owned_matches(user, image_modules):
            return 0  # already merged by this version; leave the file untouched

    if user_text is not None:
        backup = backup_path(user_path)
        if not os.path.exists(backup):
            shutil.copy2(user_path, backup)
        if user is None:
            print(f"warning: {user_path} is not a YAML mapping; backed up and replaced", file=sys.stderr)

    merged = dict(user) if isinstance(user, dict) else {}
    modules = merged.get("modules")
    modules = dict(modules) if isinstance(modules, dict) else {}
    for name in OWNED_MODULES:
        modules[name] = image_modules[name]
    merged["modules"] = modules
    write_config(user_path, merged)
    return 0


if __name__ == "__main__":
    sys.exit(main())
