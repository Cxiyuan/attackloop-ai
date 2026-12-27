#!/usr/bin/env python3
"""Compare two builds of the release artifacts and report any difference.

Two modes, usable together:

  --binaries-a DIR --binaries-b DIR
      Compare every regular file by relative path and SHA-256 (the five target
      zips and build.sh's SHA256SUMS).

  --images-a DIR --fingerprints-b DIR
      For each `<name>.oci.tar` in A, compare its SHA-256 with the
      `tar_sha256` recorded by build 2 in `<name>.json`, then compare the
      content-addressed blob sets. A mismatch is reported as the specific
      manifest/config/layer digests that are missing or extra, not just as a
      whole-archive hash difference.

Exit status is 1 if any artifact differs; the caller uploads the report and
fails the workflow. Run with the same script in both builds so the hash and
fingerprint definitions cannot drift.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import NoReturn

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oci_fingerprint import build_fingerprint  # noqa: E402


def fail(message: str) -> NoReturn:
    print(f"compare-repro: {message}", file=sys.stderr)
    raise SystemExit(2)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def regular_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            fail(f"symlink in artifact directory: {path}")
        if path.is_file():
            files[path.relative_to(root).as_posix()] = path
    return files


def compare_binaries(a_dir: Path, b_dir: Path, lines: list[str], failures: list[str]) -> None:
    lines.append("== binaries")
    a_files = regular_files(a_dir)
    b_files = regular_files(b_dir)
    for name in sorted(set(a_files) | set(b_files)):
        if name not in a_files:
            failures.append(f"binaries: {name} exists only in build 2")
            lines.append(f"FAIL {name}: missing from build 1")
            continue
        if name not in b_files:
            failures.append(f"binaries: {name} exists only in build 1")
            lines.append(f"FAIL {name}: missing from build 2")
            continue
        a_hash = sha256_file(a_files[name])
        b_hash = sha256_file(b_files[name])
        if a_hash != b_hash:
            failures.append(f"binaries: {name} differs ({a_hash} != {b_hash})")
            lines.append(f"FAIL {name}\n  build1 {a_hash}\n  build2 {b_hash}")
        else:
            lines.append(f"OK   {name} {a_hash}")


def layer_digests(fingerprint: dict) -> list[str]:
    digests: list[str] = []
    for manifest in fingerprint.get("manifests", []):
        for layer in manifest.get("layers", []):
            digest = layer.get("digest", "")
            if digest:
                digests.append(digest)
        config = manifest.get("config", {})
        digest = config.get("digest", "")
        if digest:
            digests.append(digest)
    return digests


def describe_diff(name: str, a: dict, b: dict, lines: list[str]) -> None:
    a_blobs = a.get("blobs", {})
    b_blobs = b.get("blobs", {})
    missing = sorted(set(a_blobs) - set(b_blobs))
    extra = sorted(set(b_blobs) - set(a_blobs))
    changed = sorted(
        digest
        for digest in set(a_blobs) & set(b_blobs)
        if a_blobs[digest] != b_blobs[digest]
    )
    if missing:
        lines.append(f"  only in build 1: {len(missing)} blob(s)")
        for digest in missing[:20]:
            lines.append(f"    sha256:{digest}")
    if extra:
        lines.append(f"  only in build 2: {len(extra)} blob(s)")
        for digest in extra[:20]:
            lines.append(f"    sha256:{digest}")
    if changed:
        lines.append(f"  same digest, different size: {len(changed)} blob(s)")
        for digest in changed[:20]:
            lines.append(f"    sha256:{digest}")

    a_layers = layer_digests(a)
    b_layers = layer_digests(b)
    a_only_layers = sorted(set(a_layers) - set(b_layers))
    b_only_layers = sorted(set(b_layers) - set(a_layers))
    if a_only_layers:
        lines.append(f"  config/layer digests only in build 1: {a_only_layers}")
    if b_only_layers:
        lines.append(f"  config/layer digests only in build 2: {b_only_layers}")

    a_manifests = {m.get("digest") for m in a.get("manifests", [])}
    b_manifests = {m.get("digest") for m in b.get("manifests", [])}
    if a_manifests != b_manifests:
        lines.append(
            "  manifests differ: build1="
            f"{sorted(a_manifests)} build2={sorted(b_manifests)}"
        )

    # Layer positions follow the Dockerfile step order, so a positional diff
    # names the step whose output changed.
    for mi, a_manifest in enumerate(a.get("manifests", [])):
        b_manifests_list = b.get("manifests", [])
        if mi >= len(b_manifests_list):
            continue
        b_manifest = b_manifests_list[mi]
        a_config = (a_manifest.get("config") or {}).get("digest")
        b_config = (b_manifest.get("config") or {}).get("digest")
        if a_config != b_config:
            lines.append(
                f"  manifest[{mi}] config differs: {a_config} != {b_config}"
            )
        a_layers = a_manifest.get("layers") or []
        b_layers = b_manifest.get("layers") or []
        for li in range(min(len(a_layers), len(b_layers))):
            a_digest = (a_layers[li] or {}).get("digest")
            b_digest = (b_layers[li] or {}).get("digest")
            if a_digest != b_digest:
                lines.append(
                    f"  manifest[{mi}] layer[{li}] differs: {a_digest} != {b_digest}"
                )


def compare_images(
    a_dir: Path, b_dir: Path, lines: list[str], failures: list[str]
) -> None:
    lines.append("== container images")
    tars = sorted(a_dir.glob("*.oci.tar"))
    if not tars:
        fail(f"no *.oci.tar under {a_dir}")
    for tar_path in tars:
        name = tar_path.name[: -len(".oci.tar")]
        fingerprint_path = b_dir / f"{name}.json"
        if not fingerprint_path.is_file():
            failures.append(f"images: {name}: build 2 fingerprint is missing")
            lines.append(f"FAIL {name}: {fingerprint_path.name} not found")
            continue
        try:
            second = json.loads(fingerprint_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"images: {name}: unreadable fingerprint: {exc}")
            lines.append(f"FAIL {name}: unreadable fingerprint: {exc}")
            continue

        first_hash = sha256_file(tar_path)
        second_hash = second.get("tar_sha256")
        if not second_hash:
            failures.append(f"images: {name}: build 2 recorded no tar SHA-256")
            lines.append(f"FAIL {name}: build 2 recorded no tar SHA-256")
            continue
        if first_hash != second_hash:
            failures.append(
                f"images: {name}: OCI tar differs ({first_hash} != {second_hash})"
            )
            lines.append(
                f"FAIL {name}\n  build1 {first_hash}\n  build2 {second_hash}"
            )
            try:
                first = build_fingerprint(str(tar_path))
            except SystemExit:
                lines.append("  build 1 archive cannot be read for diagnostics")
                continue
            describe_diff(name, first, second, lines)
        else:
            lines.append(f"OK   {name} {first_hash}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries-a")
    parser.add_argument("--binaries-b")
    parser.add_argument("--images-a")
    parser.add_argument("--fingerprints-b")
    parser.add_argument("--report", required=True)
    args = parser.parse_args()

    if bool(args.binaries_a) != bool(args.binaries_b):
        fail("--binaries-a and --binaries-b must be used together")
    if bool(args.images_a) != bool(args.fingerprints_b):
        fail("--images-a and --fingerprints-b must be used together")
    if not (args.binaries_a or args.images_a):
        fail("nothing to compare")

    lines: list[str] = []
    failures: list[str] = []
    if args.binaries_a:
        compare_binaries(Path(args.binaries_a), Path(args.binaries_b), lines, failures)
    if args.images_a:
        compare_images(Path(args.images_a), Path(args.fingerprints_b), lines, failures)

    lines.append("")
    if failures:
        lines.append(f"REPRODUCIBILITY FAILED: {len(failures)} difference(s)")
        for failure in failures:
            lines.append(f"- {failure}")
    else:
        lines.append("REPRODUCIBILITY PASSED: both builds are byte-identical")

    report = "\n".join(lines) + "\n"
    Path(args.report).write_text(report, encoding="utf-8")
    sys.stdout.write(report)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
