#!/usr/bin/env python3
"""Local regression test for merge-bbot-config.py's upgrade path.

Simulates an existing pre-ARTEX bbot config (no version marker, custom module
settings and a custom top-level key) and checks that the merger:

- replaces only modules.gowitness/medusa/legba with the image values;
- preserves the other module and top-level user config;
- backs the old file up to bbot.yml.artex-backup before changing it;
- is byte-for-byte idempotent on a second run (backup untouched);
- restores an image-owned key the user edited, without touching other keys;
- creates a config with the marker when none exists;
- leaves an already-merged config (marker plus the image-owned modules) alone;
- backs up and replaces a non-mapping config.

Run with a Python that has PyYAML (the image's /opt/bbot/bin/python or any venv):

    python scripts/release/test-merge-bbot-config.py
"""

import pathlib
import subprocess
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
MERGE = ROOT / "scripts" / "release" / "merge-bbot-config.py"
IMAGE = ROOT / "deploy" / "bbot" / "bbot.yml"
MARKER = "# artex-bbot-config-v2"
OWNED = ("gowitness", "medusa", "legba")


def merge(config: pathlib.Path) -> None:
    proc = subprocess.run(
        [sys.executable, str(MERGE), str(IMAGE), str(config)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(f"merge failed for {config}: {proc.stderr.strip()}")


def load(path: pathlib.Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    assert isinstance(data, dict), f"{path} is not a mapping"
    return data


def check_marker(path: pathlib.Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.startswith(MARKER + "\n"), f"{path} does not start with {MARKER!r}"


def check_owned(config: dict, image: dict, label: str) -> None:
    for name in OWNED:
        assert config["modules"][name] == image["modules"][name], f"{label}: {name} not from the image"


def main() -> int:
    image = load(IMAGE)
    check_marker(IMAGE)
    old_text = """modules:
  http:
    threads: 10
  medusa:
    snmp_wordlist: https://old.invalid/snmp.txt
  legba:
    ssh_wordlist: /old/ssh.txt
dns:
  timeout: 7
"""
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)

        # 1. Existing old config: merge, preserve other keys, back up.
        config = tmpdir / "bbot.yml"
        config.write_text(old_text, encoding="utf-8")
        merge(config)
        check_marker(config)
        merged = load(config)
        check_owned(merged, image, "old-config merge")
        assert merged["modules"]["http"]["threads"] == 10, "other module config was not preserved"
        assert merged["dns"]["timeout"] == 7, "top-level user key was not preserved"
        backup = config.with_name(config.name + ".artex-backup")
        assert backup.read_text(encoding="utf-8") == old_text, "backup does not hold the pre-merge config"

        # 2. Second run: idempotent, backup untouched.
        before = config.read_bytes()
        backup_before = backup.read_bytes()
        merge(config)
        assert config.read_bytes() == before, "second merge rewrote an already-merged config"
        assert backup.read_bytes() == backup_before, "second merge overwrote the backup"

        # 3. User edit of an owned key is restored; other edits survive.
        edited = load(config)
        edited["modules"]["http"]["threads"] = 20
        edited["modules"]["medusa"]["snmp_wordlist"] = "https://user.invalid/x"
        config.write_text(MARKER + "\n" + yaml.safe_dump(edited, sort_keys=False), encoding="utf-8")
        merge(config)
        after_edit = load(config)
        check_owned(after_edit, image, "post-edit merge")
        assert after_edit["modules"]["http"]["threads"] == 20, "unrelated user edit was lost"
        assert backup.read_bytes() == backup_before, "existing backup was overwritten"

        # 4. Missing config: created with the marker and image modules.
        fresh = tmpdir / "fresh" / "bbot.yml"
        merge(fresh)
        check_marker(fresh)
        check_owned(load(fresh), image, "fresh config")
        assert not fresh.with_name(fresh.name + ".artex-backup").exists(), "unexpected backup for a new config"

        # 4b. Already-merged config (marker plus the image-owned modules, as a
        # previous image left it): untouched, and no backup is created.
        merged_bytes = fresh.read_bytes()
        merge(fresh)
        assert fresh.read_bytes() == merged_bytes, "an already-merged fresh config was rewritten"
        assert not fresh.with_name(fresh.name + ".artex-backup").exists(), \
            "a backup was created for an already-merged config"

        # 5. Non-mapping config: backed up and replaced.
        broken = tmpdir / "broken.yml"
        broken.write_text("- not\n- a\n- mapping\n", encoding="utf-8")
        merge(broken)
        check_marker(broken)
        check_owned(load(broken), image, "broken config")
        broken_backup = broken.with_name(broken.name + ".artex-backup")
        assert broken_backup.read_text(encoding="utf-8") == "- not\n- a\n- mapping\n", "broken config was not backed up"

    print("merge-bbot-config tests: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
