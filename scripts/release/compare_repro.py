#!/usr/bin/env python3
"""Compare two builds of the release artifacts and report any difference.

Two modes, usable together:

  --binaries-a DIR --binaries-b DIR
      Compare every regular file by relative path and SHA-256 (the five target
      zips and build.sh's SHA256SUMS).

  --fingerprints-a DIR --fingerprints-b DIR
      Compare the `<name>.fingerprint.json` files written by
      scripts/release/oci_fingerprint.py in the two image builds. Each
      fingerprint records the OCI tar SHA-256, the index, every manifest and
      the complete blob digest/size set, so no OCI tar is needed in the
      comparison (or in artifact storage). A mismatch is reported as the image
      and the specific manifest/config/layer digests that differ.

A fingerprint is validated before it is compared: the tar digest must be a
64-hex SHA-256, every blob must be a 64-hex digest with a size, and every
manifest/config/layer descriptor must resolve to a blob of the recorded size.
This keeps a truncated or hand-edited fingerprint from passing as evidence.

Exit status is 1 if any artifact differs; the caller uploads the report and
fails the workflow. Run with the same script in both builds so the hash and
fingerprint definitions cannot drift.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import NoReturn

HEX64 = re.compile(r"^[0-9a-f]{64}$")
FINGERPRINT_SUFFIX = ".fingerprint.json"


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


def check_digest(value: object) -> str | None:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return None
    hexdigest = value.split(":", 1)[1]
    if not HEX64.fullmatch(hexdigest):
        return None
    return hexdigest


def validate_fingerprint(
    name: str, fingerprint: dict, lines: list[str], failures: list[str]
) -> bool:
    """Check that a fingerprint has the evidence needed for comparison."""

    ok = True

    def bad(message: str) -> None:
        nonlocal ok
        ok = False
        failures.append(f"images: {name}: {message}")
        lines.append(f"FAIL {name}: {message}")

    tar_sha = fingerprint.get("tar_sha256")
    if not isinstance(tar_sha, str) or not HEX64.fullmatch(tar_sha):
        bad("tar_sha256 is not a 64-hex SHA-256")

    blobs = fingerprint.get("blobs")
    if not isinstance(blobs, dict) or not blobs:
        bad("blobs is empty or not an object")
        blobs = {}
    else:
        for digest, size in blobs.items():
            if not isinstance(digest, str) or not HEX64.fullmatch(digest):
                bad(f"blob name {digest!r} is not a 64-hex digest")
                continue
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                bad(f"blob sha256:{digest} has an invalid size")

    manifests = fingerprint.get("manifests")
    if not isinstance(manifests, list) or not manifests:
        bad("manifests is empty or not an array")
        manifests = []

    manifest_digests: set[str] = set()
    for mi, manifest in enumerate(manifests):
        if not isinstance(manifest, dict):
            bad(f"manifest[{mi}] is not an object")
            continue
        manifest_hex = check_digest(manifest.get("digest"))
        if manifest_hex is None:
            bad(f"manifest[{mi}] digest is not sha256:<64-hex>")
        else:
            manifest_digests.add(manifest.get("digest"))
            if manifest_hex not in blobs:
                bad(f"manifest[{mi}] digest is missing from blobs")

        descriptors: list[tuple[str, dict]] = []
        config = manifest.get("config")
        if isinstance(config, dict):
            descriptors.append(("config", config))
        else:
            bad(f"manifest[{mi}] has no config descriptor")
        layers = manifest.get("layers")
        if isinstance(layers, list):
            descriptors.extend(
                (f"layer[{li}]", layer)
                for li, layer in enumerate(layers)
                if isinstance(layer, dict)
            )
            if len(descriptors) - (1 if isinstance(config, dict) else 0) != len(layers):
                bad(f"manifest[{mi}] has a non-object layer descriptor")
        else:
            bad(f"manifest[{mi}] has no layers array")

        for label, descriptor in descriptors:
            digest_hex = check_digest(descriptor.get("digest"))
            if digest_hex is None:
                bad(f"manifest[{mi}].{label} digest is not sha256:<64-hex>")
                continue
            if digest_hex not in blobs:
                bad(f"manifest[{mi}].{label} is missing from blobs")
                continue
            if descriptor.get("size") != blobs[digest_hex]:
                bad(
                    f"manifest[{mi}].{label} size {descriptor.get('size')!r} "
                    f"does not match blob size {blobs[digest_hex]}"
                )

    index = fingerprint.get("index")
    if not isinstance(index, dict):
        bad("index is not an object")
    else:
        index_manifests = index.get("manifests")
        if not isinstance(index_manifests, list) or not index_manifests:
            bad("index.manifests is empty or not an array")
        else:
            for ii, descriptor in enumerate(index_manifests):
                if not isinstance(descriptor, dict):
                    bad(f"index.manifests[{ii}] is not an object")
                    continue
                digest = descriptor.get("digest")
                if digest not in manifest_digests:
                    bad(f"index.manifests[{ii}] digest has no manifest entry")

    return ok


def load_fingerprints(
    root: Path, lines: list[str], failures: list[str]
) -> dict[str, dict | None]:
    files = sorted(root.glob(f"*{FINGERPRINT_SUFFIX}"))
    if not files:
        fail(f"no *{FINGERPRINT_SUFFIX} under {root}")
    # None marks a fingerprint that was present but failed validation, so the
    # comparison does not report the same malformed file again as "missing".
    fingerprints: dict[str, dict | None] = {}
    for path in files:
        name = path.name[: -len(FINGERPRINT_SUFFIX)]
        if name in fingerprints:
            failures.append(f"images: duplicate fingerprint for {name}")
            lines.append(f"FAIL {name}: duplicate fingerprint")
            continue
        try:
            fingerprint = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"images: {name}: unreadable fingerprint: {exc}")
            lines.append(f"FAIL {name}: unreadable fingerprint: {exc}")
            fingerprints[name] = None
            continue
        if not isinstance(fingerprint, dict):
            failures.append(f"images: {name}: fingerprint is not an object")
            lines.append(f"FAIL {name}: fingerprint is not an object")
            fingerprints[name] = None
            continue
        fingerprints[name] = (
            fingerprint
            if validate_fingerprint(name, fingerprint, lines, failures)
            else None
        )
    return fingerprints


def compare_fingerprints(
    name: str, a: dict, b: dict, lines: list[str], failures: list[str]
) -> None:
    start = len(failures)

    a_tar = a.get("tar_sha256")
    b_tar = b.get("tar_sha256")
    if a_tar != b_tar:
        failures.append(
            f"images: {name}: OCI tar SHA-256 differs ({a_tar} != {b_tar})"
        )
        lines.append(f"FAIL {name}: OCI tar SHA-256\n  build1 {a_tar}\n  build2 {b_tar}")

    a_blobs = a.get("blobs", {})
    b_blobs = b.get("blobs", {})
    missing = sorted(set(a_blobs) - set(b_blobs))
    extra = sorted(set(b_blobs) - set(a_blobs))
    resized = sorted(
        digest
        for digest in set(a_blobs) & set(b_blobs)
        if a_blobs[digest] != b_blobs[digest]
    )
    if missing:
        failures.append(f"images: {name}: {len(missing)} blob(s) only in build 1")
        lines.append(f"  blobs only in build 1: {len(missing)}")
        lines.extend(f"    sha256:{digest}" for digest in missing[:20])
    if extra:
        failures.append(f"images: {name}: {len(extra)} blob(s) only in build 2")
        lines.append(f"  blobs only in build 2: {len(extra)}")
        lines.extend(f"    sha256:{digest}" for digest in extra[:20])
    if resized:
        failures.append(f"images: {name}: {len(resized)} blob(s) changed size")
        lines.append(f"  blobs with a different size: {len(resized)}")
        lines.extend(f"    sha256:{digest}" for digest in resized[:20])

    if a.get("index") != b.get("index"):
        failures.append(f"images: {name}: OCI index.json differs")
        lines.append("  index.json differs")

    a_manifests = a.get("manifests", [])
    b_manifests = b.get("manifests", [])
    a_digests = [manifest.get("digest") for manifest in a_manifests]
    b_digests = [manifest.get("digest") for manifest in b_manifests]
    if a_digests != b_digests:
        failures.append(f"images: {name}: manifest list differs")
        lines.append(f"  manifest digests: build1={a_digests} build2={b_digests}")

    # Layer positions follow the Dockerfile step order, so a positional diff
    # names the step whose output changed.
    for mi in range(min(len(a_manifests), len(b_manifests))):
        a_manifest = a_manifests[mi]
        b_manifest = b_manifests[mi]
        a_config = (a_manifest.get("config") or {}).get("digest")
        b_config = (b_manifest.get("config") or {}).get("digest")
        if a_config != b_config:
            failures.append(f"images: {name}: manifest[{mi}] config differs")
            lines.append(
                f"  manifest[{mi}] config differs: {a_config} != {b_config}"
            )
        a_layers = a_manifest.get("layers") or []
        b_layers = b_manifest.get("layers") or []
        if len(a_layers) != len(b_layers):
            failures.append(
                f"images: {name}: manifest[{mi}] layer count differs "
                f"({len(a_layers)} != {len(b_layers)})"
            )
        for li in range(min(len(a_layers), len(b_layers))):
            a_digest = (a_layers[li] or {}).get("digest")
            b_digest = (b_layers[li] or {}).get("digest")
            if a_digest != b_digest:
                failures.append(
                    f"images: {name}: manifest[{mi}] layer[{li}] differs"
                )
                lines.append(
                    f"  manifest[{mi}] layer[{li}] differs: "
                    f"{a_digest} != {b_digest}"
                )

    if len(failures) == start:
        lines.append(f"OK   {name} {a_tar}")


def compare_images(
    a_dir: Path, b_dir: Path, lines: list[str], failures: list[str]
) -> None:
    lines.append("== container images (fingerprints, no OCI tar)")
    a_fingerprints = load_fingerprints(a_dir, lines, failures)
    b_fingerprints = load_fingerprints(b_dir, lines, failures)
    for name in sorted(set(a_fingerprints) | set(b_fingerprints)):
        if name not in a_fingerprints:
            failures.append(f"images: {name}: build 1 fingerprint is missing")
            lines.append(f"FAIL {name}: missing from build 1")
        elif name not in b_fingerprints:
            failures.append(f"images: {name}: build 2 fingerprint is missing")
            lines.append(f"FAIL {name}: missing from build 2")
        elif a_fingerprints[name] is None or b_fingerprints[name] is None:
            # Validation already recorded the cause.
            continue
        else:
            compare_fingerprints(
                name, a_fingerprints[name], b_fingerprints[name], lines, failures
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries-a")
    parser.add_argument("--binaries-b")
    parser.add_argument("--fingerprints-a")
    parser.add_argument("--fingerprints-b")
    parser.add_argument("--report", required=True)
    args = parser.parse_args()

    if bool(args.binaries_a) != bool(args.binaries_b):
        fail("--binaries-a and --binaries-b must be used together")
    if bool(args.fingerprints_a) != bool(args.fingerprints_b):
        fail("--fingerprints-a and --fingerprints-b must be used together")
    if not (args.binaries_a or args.fingerprints_a):
        fail("nothing to compare")

    lines: list[str] = []
    failures: list[str] = []
    if args.binaries_a:
        compare_binaries(Path(args.binaries_a), Path(args.binaries_b), lines, failures)
    if args.fingerprints_a:
        compare_images(
            Path(args.fingerprints_a), Path(args.fingerprints_b), lines, failures
        )

    lines.append("")
    if failures:
        lines.append(f"REPRODUCIBILITY FAILED: {len(failures)} difference(s)")
        for failure in failures:
            lines.append(f"- {failure}")
    else:
        lines.append(
            "REPRODUCIBILITY PASSED: both builds match "
            "(binary hashes and image fingerprints)"
        )

    report = "\n".join(lines) + "\n"
    Path(args.report).write_text(report, encoding="utf-8")
    sys.stdout.write(report)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
