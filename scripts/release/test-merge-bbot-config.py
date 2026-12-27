#!/usr/bin/env python3
"""Local regression test for merge-bbot-config.py.

Simulates an existing pre-ARTEX bbot config (no version marker, custom module
settings, operator sub-keys under the image-owned modules and a custom top-level
key) and checks that the merger:

- deep-merges only modules.gowitness/medusa/legba: image keys win, operator
  sub-keys the image does not own (threads, concurrency, ...) are preserved;
- preserves the other module and top-level user config;
- backs the old file up to bbot.yml.artex-backup before changing it;
- is byte-for-byte idempotent on a second run (backup untouched);
- restores an image-owned key the user edited, without touching other keys;
- creates a config with the marker when none exists, keeping 0600;
- leaves an already-merged config (marker plus the image-owned keys) alone;
- backs up and replaces a non-mapping and a non-UTF-8 config;
- fails closed (exit 1, message on stderr, user config untouched) on a symlinked
  user config, a missing/untagged/incomplete image config, a user config that is
  a directory, and an unreadable user config.

Run with a Python that has PyYAML (the image's /opt/bbot/bin/python or any venv):

    python scripts/release/test-merge-bbot-config.py
"""

import os
import pathlib
import stat
import subprocess
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
MERGE = ROOT / "scripts" / "release" / "merge-bbot-config.py"
IMAGE = ROOT / "deploy" / "bbot" / "bbot.yml"
MARKER = "# artex-bbot-config-v2"
OWNED = ("gowitness", "medusa", "legba")


def run(image: pathlib.Path, config: pathlib.Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(MERGE), str(image), str(config), *extra],
        capture_output=True,
        text=True,
    )


def merge(image: pathlib.Path, config: pathlib.Path, *extra: str) -> None:
    proc = run(image, config, *extra)
    if proc.returncode != 0:
        raise AssertionError(f"merge failed for {config}: {proc.stderr.strip()}")


def must_fail(image: pathlib.Path, config: pathlib.Path, needle: str, *extra: str) -> str:
    proc = run(image, config, *extra)
    assert proc.returncode == 1, f"expected exit 1 for {config}, got {proc.returncode} ({proc.stderr.strip()})"
    assert needle in proc.stderr, f"stderr for {config} does not mention {needle!r}: {proc.stderr.strip()}"
    return proc.stderr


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
        got = config["modules"][name]
        for key, value in image["modules"][name].items():
            assert got[key] == value, f"{label}: {name}.{key} not from the image"


def main() -> int:
    image = load(IMAGE)
    check_marker(IMAGE)
    old_text = """modules:
  http:
    threads: 10
  gowitness:
    threads: 5
  medusa:
    snmp_wordlist: https://old.invalid/snmp.txt
    concurrency: 9
  legba:
    ssh_wordlist: /old/ssh.txt
    threads: 4
dns:
  timeout: 7
"""
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)

        # 1. Existing old config: deep merge, preserve operator keys, back up.
        config = tmpdir / "bbot.yml"
        config.write_text(old_text, encoding="utf-8")
        os.chmod(config, 0o640)
        merge(IMAGE, config)
        check_marker(config)
        merged = load(config)
        check_owned(merged, image, "old-config merge")
        assert merged["modules"]["http"]["threads"] == 10, "other module config was not preserved"
        assert merged["dns"]["timeout"] == 7, "top-level user key was not preserved"
        assert merged["modules"]["gowitness"]["threads"] == 5, "operator sub-key under gowitness was lost"
        assert merged["modules"]["medusa"]["concurrency"] == 9, "operator sub-key under medusa was lost"
        assert merged["modules"]["legba"]["threads"] == 4, "operator sub-key under legba was lost"
        assert stat.S_IMODE(os.stat(config).st_mode) == 0o640, "existing mode was not preserved"
        backup = config.with_name(config.name + ".artex-backup")
        assert backup.read_text(encoding="utf-8") == old_text, "backup does not hold the pre-merge config"

        # 2. Second run: idempotent, backup untouched.
        before = config.read_bytes()
        backup_before = backup.read_bytes()
        merge(IMAGE, config)
        assert config.read_bytes() == before, "second merge rewrote an already-merged config"
        assert backup.read_bytes() == backup_before, "second merge overwrote the backup"

        # 3. User edit of an image-owned key is restored; other edits survive.
        edited = load(config)
        edited["modules"]["http"]["threads"] = 20
        edited["modules"]["medusa"]["snmp_wordlist"] = "https://user.invalid/x"
        edited["modules"]["medusa"]["concurrency"] = 11
        config.write_text(MARKER + "\n" + yaml.safe_dump(edited, sort_keys=False), encoding="utf-8")
        merge(IMAGE, config)
        after_edit = load(config)
        check_owned(after_edit, image, "post-edit merge")
        assert after_edit["modules"]["http"]["threads"] == 20, "unrelated user edit was lost"
        assert after_edit["modules"]["medusa"]["concurrency"] == 11, "operator sub-key was lost on re-merge"
        assert backup.read_bytes() == backup_before, "existing backup was overwritten"

        # 4. Missing config: created with the marker and image modules, 0600.
        fresh = tmpdir / "fresh" / "bbot.yml"
        merge(IMAGE, fresh)
        check_marker(fresh)
        check_owned(load(fresh), image, "fresh config")
        assert stat.S_IMODE(os.stat(fresh).st_mode) == 0o600, "new config is not 0600"
        assert not fresh.with_name(fresh.name + ".artex-backup").exists(), "unexpected backup for a new config"

        # 4b. Already-merged config (marker plus the image-owned keys, as a
        # previous image left it): untouched, and no backup is created.
        merged_bytes = fresh.read_bytes()
        merge(IMAGE, fresh)
        assert fresh.read_bytes() == merged_bytes, "an already-merged fresh config was rewritten"
        assert not fresh.with_name(fresh.name + ".artex-backup").exists(), \
            "a backup was created for an already-merged config"

        # 5. Non-mapping config: backed up and replaced.
        broken = tmpdir / "broken.yml"
        broken.write_text("- not\n- a\n- mapping\n", encoding="utf-8")
        merge(IMAGE, broken)
        check_marker(broken)
        check_owned(load(broken), image, "broken config")
        broken_backup = broken.with_name(broken.name + ".artex-backup")
        assert broken_backup.read_text(encoding="utf-8") == "- not\n- a\n- mapping\n", "broken config was not backed up"

        # 6. Non-UTF-8 config: backed up byte-for-byte and replaced.
        binary = tmpdir / "binary.yml"
        binary_bytes = b"modules:\n  medusa:\n    snmp_wordlist: \xff\xfe\n"
        binary.write_bytes(binary_bytes)
        merge(IMAGE, binary)
        check_marker(binary)
        check_owned(load(binary), image, "non-UTF-8 config")
        binary_backup = binary.with_name(binary.name + ".artex-backup")
        assert binary_backup.read_bytes() == binary_bytes, "non-UTF-8 config was not backed up byte-for-byte"

        # 7. Symlinked user config: refused, the target is untouched.
        target = tmpdir / "shared.yml"
        target.write_text(old_text, encoding="utf-8")
        link = tmpdir / "linked.yml"
        link.symlink_to(target)
        must_fail(IMAGE, link, "symlink")
        assert link.is_symlink(), "the symlink was replaced"
        assert target.read_text(encoding="utf-8") == old_text, "the symlink target was modified"

        # 8. Missing image config: fail closed.
        must_fail(tmpdir / "absent.yml", tmpdir / "u1.yml", "does not exist")
        assert not (tmpdir / "u1.yml").exists(), "a config was written despite a missing image config"

        # 9. Untagged image config: fail closed.
        untagged = tmpdir / "untagged.yml"
        untagged.write_text(IMAGE.read_text(encoding="utf-8").replace(MARKER + "\n", "", 1), encoding="utf-8")
        must_fail(untagged, tmpdir / "u2.yml", "does not start with the config marker")

        # 10. Image config without an owned module: fail closed.
        incomplete = tmpdir / "incomplete.yml"
        partial = load(IMAGE)
        del partial["modules"]["legba"]
        incomplete.write_text(MARKER + "\n" + yaml.safe_dump(partial, sort_keys=False), encoding="utf-8")
        must_fail(incomplete, tmpdir / "u3.yml", "missing module config")

        # 11. User config path is a directory: fail closed.
        directory = tmpdir / "as-dir"
        directory.mkdir()
        must_fail(IMAGE, directory, "is a directory")

        # 11b. Image top-level keys are applied to the user config, and operator
        #      sub-keys the image does not set under them survive.
        with_deps = tmpdir / "deps-user.yml"
        with_deps.write_text(
            "modules:\n  http:\n    threads: 4\n"
            "deps:\n  ffuf:\n    version: 2.1.0\n  behavior: abort_on_failure\n",
            encoding="utf-8",
        )
        merge(IMAGE, with_deps)
        merged_deps = load(with_deps)
        assert merged_deps["deps"]["behavior"] == "disable", \
            "the image's deps.behavior was not applied over the user value"
        assert merged_deps["deps"]["ffuf"]["version"] == "2.1.0", \
            "the operator's deps.ffuf.version was not preserved"
        assert merged_deps["modules"]["http"]["threads"] == 4, "a module edit was lost"

        # 11c. --overrides wins over both the image and the user config, the result
        #      is idempotent, and the overrides file is required to be a mapping.
        overrides = tmpdir / "overrides.yml"
        overrides.write_text(
            "dns:\n  disable: true\nspeculate: false\ndnsresolve: false\n", encoding="utf-8"
        )
        dry = tmpdir / "dry-run.yml"
        dry.write_text("modules:\n  http:\n    threads: 6\n", encoding="utf-8")
        merge(IMAGE, dry, "--overrides", str(overrides))
        dry_data = load(dry)
        assert dry_data["dns"]["disable"] is True, "the dns override was not applied"
        assert dry_data["speculate"] is False, "the speculate override was not applied"
        assert dry_data["dnsresolve"] is False, "the dnsresolve override was not applied"
        assert dry_data["modules"]["http"]["threads"] == 6, "a user module key was lost"
        assert dry_data["deps"]["behavior"] == "disable", "the image deps key was lost"
        before_dry = dry.read_bytes()
        merge(IMAGE, dry, "--overrides", str(overrides))
        assert dry.read_bytes() == before_dry, "an identical override merge rewrote the file"

        merge(IMAGE, tmpdir / "dry-run-eq.yml", f"--overrides={overrides}")
        assert load(tmpdir / "dry-run-eq.yml")["dns"]["disable"] is True, "--overrides= form failed"

        must_fail(IMAGE, tmpdir / "dry-missing.yml", "does not exist", "--overrides", str(tmpdir / "nope.yml"))
        not_mapping = tmpdir / "not-mapping.yml"
        not_mapping.write_text("- a\n- b\n", encoding="utf-8")
        must_fail(IMAGE, tmpdir / "dry-bad.yml", "not a YAML mapping", "--overrides", str(not_mapping))

        # 11d. Unknown options and a missing --overrides value are usage errors.
        for args in (("--overrides",), ("--bogus",)):
            proc = run(IMAGE, tmpdir / "usage.yml", *args)
            assert proc.returncode == 2, f"expected exit 2 for {args}, got {proc.returncode}"

        # 12. Unreadable user config: fail closed (skipped when running as root).
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            unreadable = tmpdir / "unreadable.yml"
            unreadable.write_text(old_text, encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                must_fail(IMAGE, unreadable, "permission denied")
                assert not unreadable.with_name(unreadable.name + ".artex-backup").exists(), \
                    "a backup was created for an unreadable config"
            finally:
                os.chmod(unreadable, 0o600)

    print("merge-bbot-config tests: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
