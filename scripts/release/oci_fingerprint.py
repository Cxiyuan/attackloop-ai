#!/usr/bin/env python3
"""Describe an OCI image archive for the double-build reproducibility check.

The fingerprint is also the published image proof: OCI tars are multi-GB and
are never uploaded, so the release carries this JSON (tar SHA-256 plus every
blob digest) next to the image SBOM.

Input is either the OCI layout directory written by BuildKit
(`--output type=oci,dest=<dir>`) or the deterministic tar produced by
pack_oci.py. Output is a JSON fingerprint consumed by compare_repro.py:

  * sha256 of the tar file (null for a directory input);
  * the index.json descriptors, and for each manifest its config and layer
    descriptors (digest, size, mediaType);
  * every blob in the layout (name -> size).

Layer and config blobs are content-addressed, so when two builds differ the
blob set tells us exactly which layer or config changed instead of only that
the archive hash differs. Manifest/config blobs are re-hashed and verified
against their names while reading them; layer bodies are covered by the tar
hash and are not re-read here (images can be multi-GB).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tarfile
from typing import NoReturn


def fail(message: str) -> NoReturn:
    print(f"oci-fingerprint: {message}", file=sys.stderr)
    raise SystemExit(1)


class Layout:
    """Read-only view of a layout directory or a tar archive of one."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.is_tar = os.path.isfile(path)
        self._tar: tarfile.TarFile | None = None
        self._members: dict[str, tarfile.TarInfo] = {}
        if self.is_tar:
            self._tar = tarfile.open(path, mode="r:")
            for member in self._tar.getmembers():
                if not member.isfile():
                    continue
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                self._members[name] = member
        elif not os.path.isdir(path):
            fail(f"not a file or directory: {path}")

    def close(self) -> None:
        if self._tar is not None:
            self._tar.close()

    def has(self, rel: str) -> bool:
        if self.is_tar:
            return rel in self._members
        return os.path.isfile(os.path.join(self.path, rel))

    def read(self, rel: str) -> bytes:
        if self.is_tar:
            assert self._tar is not None
            member = self._members.get(rel)
            if member is None:
                fail(f"missing {rel}")
            handle = self._tar.extractfile(member)
            if handle is None:
                fail(f"cannot read {rel}")
            return handle.read()
        with open(os.path.join(self.path, rel), "rb") as handle:
            return handle.read()

    def blob_sizes(self) -> dict[str, int]:
        sizes: dict[str, int] = {}
        prefix = "blobs/sha256/"
        if self.is_tar:
            for name, member in self._members.items():
                if name.startswith(prefix) and "/" not in name[len(prefix) :]:
                    sizes[name[len(prefix) :]] = member.size
        else:
            blobs_dir = os.path.join(self.path, "blobs", "sha256")
            if os.path.isdir(blobs_dir):
                for name in sorted(os.listdir(blobs_dir)):
                    full = os.path.join(blobs_dir, name)
                    if os.path.isfile(full) and "/" not in name:
                        sizes[name] = os.path.getsize(full)
        return sizes


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_json_blob(layout: Layout, digest: str, where: str) -> dict:
    if not digest.startswith("sha256:"):
        fail(f"{where}: unsupported digest {digest!r}")
    hexdigest = digest.split(":", 1)[1]
    if not layout.has(f"blobs/sha256/{hexdigest}"):
        fail(f"{where}: {digest} is missing from the layout")
    body = layout.read(f"blobs/sha256/{hexdigest}")
    if hashlib.sha256(body).hexdigest() != hexdigest:
        fail(f"{where}: {digest} does not match its content")
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        fail(f"{where}: {digest} is not valid JSON: {exc}")


def describe(layout: Layout) -> dict:
    if not layout.has("oci-layout"):
        fail("layout has no oci-layout marker")
    # index.json is not content-addressed; read it directly.
    try:
        index = json.loads(layout.read("index.json"))
    except json.JSONDecodeError as exc:
        fail(f"index.json is not valid JSON: {exc}")

    manifests = []
    for number, descriptor in enumerate(index.get("manifests", [])):
        digest = descriptor.get("digest", "")
        manifest = parse_json_blob(layout, digest, f"index.manifests[{number}]")
        manifests.append(
            {
                "digest": digest,
                "mediaType": descriptor.get("mediaType", ""),
                "config": manifest.get("config", {}),
                "layers": manifest.get("layers", []),
            }
        )

    return {
        "index": index,
        "manifests": manifests,
        "blobs": layout.blob_sizes(),
    }


def build_fingerprint(path: str) -> dict:
    layout = Layout(path)
    try:
        fingerprint = describe(layout)
    finally:
        layout.close()
    fingerprint["tar_sha256"] = sha256_file(path) if layout.is_tar else None
    return fingerprint


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", help="OCI layout directory or .oci.tar")
    parser.add_argument("--output", help="write JSON here instead of stdout")
    args = parser.parse_args()

    fingerprint = build_fingerprint(args.layout)
    payload = json.dumps(fingerprint, indent=2, sort_keys=True) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(payload)
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
