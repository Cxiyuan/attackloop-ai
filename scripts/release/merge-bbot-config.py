#!/usr/bin/env python3
"""Merge the image's bbot module config into a scan HOME config.

bbot reads ``$HOME/.config/bbot/bbot.yml``; the image ships the module settings
that point medusa/legba at the baked SecLists wordlists and gowitness at the
pinned chromium, and the bbot wrapper runs this script on every invocation so the
executor's HOME gets them too.

Upgrade path: bbot creates the file itself on first run, so "copy only when
missing" would never update an existing deployment. This script instead:

- deep-merges only ``modules.gowitness``, ``modules.medusa`` and ``modules.legba``
  (the module keys the image owns): image keys win, operator sub-keys the image
  does not set (``threads``, ``concurrency``, ...) are preserved;
- applies every other top-level key the image ships the same way (``deps`` today,
  so the image's ``deps.behavior: disable`` reaches existing deployments while
  operator sub-keys such as ``deps.ffuf.version`` survive);
- preserves every other module and every other top-level user key;
- optionally applies an ``--overrides`` mapping on top of the result (used by the
  Dockerfile to build the DNS-disabled dry-run config, which then goes through the
  same structured merge instead of a YAML text append);
- copies an existing config to ``bbot.yml.artex-backup`` once, before the first
  change (the backup is never overwritten);
- writes ``# artex-bbot-config-v2`` as the first line and skips the write when the
  file already equals the merged result byte for byte, so repeated runs are
  idempotent;
- backs up a non-mapping or non-UTF-8 existing config and replaces it with the
  image config, so a broken file cannot keep the baked data paths off.

Failures are fail-closed, because the caller must not run bbot against a config
without the baked data paths: a missing/unreadable/untagged image config, a missing
or non-mapping overrides file, an unreadable user config, a symlinked user config
(``os.replace`` would replace the link, not its target), a backup or write error
all exit 1 with a message on stderr. Only "the config already matches" exits 0
without writing.

The file is rewritten from the parsed YAML values, so comments in an existing
config are not carried over (key order is kept); ``bbot.yml.artex-backup`` holds
the original bytes. bbot itself does not read comments, and the image config's own
header is re-emitted from the marker line.

Usage: merge-bbot-config.py <image-config> <user-config> [--overrides <file>]
"""

import os
import shutil
import stat
import sys
import tempfile

import yaml

MARKER_LINE = "# artex-bbot-config-v2"
OWNED_MODULES = ("gowitness", "medusa", "legba")

MISSING = "missing"
UNPARSEABLE = "unparseable"
OK = "ok"


def fail(message: str) -> "NoReturn":
    print(f"merge-bbot-config: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_text(path: str, what: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except UnicodeDecodeError as exc:
        fail(f"{what} {path} is not valid UTF-8: {exc}")
    except FileNotFoundError:
        fail(f"{what} {path} does not exist")
    except IsADirectoryError:
        fail(f"{what} {path} is a directory, not a file")
    except PermissionError:
        fail(f"cannot read {what} {path}: permission denied")
    except OSError as exc:
        fail(f"cannot read {what} {path}: {exc}")


def load_mapping(path: str, what: str) -> dict:
    """Read a YAML mapping, or exit 1 with a specific message."""
    text = read_text(path, what)
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        fail(f"{what} {path} is not valid YAML: {exc}")
    if not isinstance(data, dict):
        fail(f"{what} {path} is not a YAML mapping")
    return data


def load_image(path: str) -> dict:
    """Return the image config mapping, or exit 1."""
    text = read_text(path, "image config")
    if not text.startswith(MARKER_LINE):
        fail(f"image config {path} does not start with the config marker {MARKER_LINE!r}")
    data = load_mapping(path, "image config")
    modules = data.get("modules")
    if not isinstance(modules, dict):
        fail(f"image config {path} has no modules mapping")
    missing = [name for name in OWNED_MODULES if name not in modules]
    if missing:
        fail(f"image config {path} is missing module config for: {', '.join(missing)}")
    return data


def load_user(path: str) -> "tuple[str, dict | None, str | None]":
    """Return (state, mapping, raw text) for the user config."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        return MISSING, {}, None
    except UnicodeDecodeError:
        return UNPARSEABLE, None, ""
    except IsADirectoryError:
        fail(f"user config {path} is a directory, not a file")
    except PermissionError:
        fail(f"cannot read user config {path}: permission denied")
    except OSError as exc:
        fail(f"cannot read user config {path}: {exc}")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return UNPARSEABLE, None, text
    if data is None:
        return OK, {}, text
    if not isinstance(data, dict):
        return UNPARSEABLE, None, text
    return OK, data, text


def backup_path(user_path: str) -> str:
    return user_path + ".artex-backup"


def merge_owned(image_value, user_value):
    """Image keys win; operator sub-keys the image does not set are preserved."""
    if isinstance(image_value, dict):
        merged = dict(user_value) if isinstance(user_value, dict) else {}
        for key, value in image_value.items():
            merged[key] = merge_owned(value, merged.get(key))
        return merged
    return image_value


def apply_image(user: dict, image: dict) -> dict:
    """Return the merged config: image-owned keys win, operator keys survive.

    The image owns its three module entries and every other top-level key it ships
    (``deps`` today): nested mappings are merged key by key, so operator sub-keys
    the image does not set are preserved. Everything else in the user config is
    kept as-is.
    """
    merged = dict(user)
    for key, value in image.items():
        if key == "modules":
            modules = merged.get("modules")
            modules = dict(modules) if isinstance(modules, dict) else {}
            for name in OWNED_MODULES:
                if name in value:
                    modules[name] = merge_owned(value[name], modules.get(name))
            merged["modules"] = modules
        else:
            merged[key] = merge_owned(value, merged.get(key))
    return merged


def rendered(data: dict) -> str:
    return MARKER_LINE + "\n" + yaml.safe_dump(data, sort_keys=False)


def make_backup(user_path: str) -> None:
    backup = backup_path(user_path)
    if os.path.exists(backup):
        return
    try:
        shutil.copy2(user_path, backup)
    except OSError as exc:
        fail(f"cannot back up {user_path} to {backup}: {exc}")


def write_config(user_path: str, data: dict) -> None:
    out = rendered(data)
    directory = os.path.dirname(user_path) or "."
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        fail(f"cannot create {directory}: {exc}")
    try:
        mode = stat.S_IMODE(os.stat(user_path).st_mode)
    except FileNotFoundError:
        mode = 0o600
    except OSError as exc:
        fail(f"cannot stat {user_path}: {exc}")
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".bbot.yml.")
    except OSError as exc:
        fail(f"cannot create a temporary file in {directory}: {exc}")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(out)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, user_path)
    except OSError as exc:
        fail(f"cannot write {user_path}: {exc}")
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def parse_args(argv: "list[str]") -> "tuple[str, str, str | None]":
    overrides = None
    rest = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--overrides":
            index += 1
            if index >= len(argv):
                print("merge-bbot-config.py: --overrides needs a file", file=sys.stderr)
                raise SystemExit(2)
            overrides = argv[index]
        elif arg.startswith("--overrides="):
            overrides = arg.split("=", 1)[1]
        elif arg.startswith("-"):
            print(f"merge-bbot-config.py: unknown option {arg}", file=sys.stderr)
            raise SystemExit(2)
        else:
            rest.append(arg)
        index += 1
    if len(rest) != 2:
        print(
            "usage: merge-bbot-config.py <image-config> <user-config> [--overrides <file>]",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return rest[0], rest[1], overrides


def main() -> int:
    image_path, user_path, overrides_path = parse_args(sys.argv[1:])
    image = load_image(image_path)
    overrides = load_mapping(overrides_path, "overrides file") if overrides_path else {}

    if os.path.islink(user_path):
        fail(
            f"user config {user_path} is a symlink; refusing to replace the link "
            "(write the merged config to a real file, or remove the link)"
        )

    state, user, user_text = load_user(user_path)
    merged = apply_image(user if isinstance(user, dict) else {}, image)
    if overrides:
        merged = merge_owned(overrides, merged)

    if state == OK and user_text == rendered(merged):
        return 0  # already merged by this version; leave the file untouched

    if state != MISSING:
        make_backup(user_path)
        if state == UNPARSEABLE:
            print(
                f"warning: {user_path} is not a YAML mapping; backed up to "
                f"{backup_path(user_path)} and replaced with the image config",
                file=sys.stderr,
            )

    write_config(user_path, merged)
    return 0


if __name__ == "__main__":
    sys.exit(main())
