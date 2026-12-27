#!/usr/bin/env python3
"""Pack an OCI image layout directory into a deterministic tar archive.

The release workflow builds every container image twice and compares the
SHA-256 of the resulting OCI archive. BuildKit already rewrites layer and
config timestamps to SOURCE_DATE_EPOCH (`rewrite-timestamp=true`), but the tar
container itself would still carry the extraction order and mtimes of the
layout directory. This script removes that last source of variance:

  * entries are added in byte-wise sorted path order;
  * every entry gets mtime = SOURCE_DATE_EPOCH, uid/gid 0 and empty owner names;
  * directory/file modes are normalised (0755/0644);
  * the header format is fixed (ustar), so no PAX headers with host paths leak.

It refuses symlinks and non-regular files: the OCI image layout produced by
BuildKit is plain files and directories. Reading an archive back (for the
reproducibility check) is done by oci_fingerprint.py.
"""

from __future__ import annotations

import argparse
import os
import sys
import tarfile
from typing import NoReturn


def fail(message: str) -> NoReturn:
    print(f"pack-oci: {message}", file=sys.stderr)
    raise SystemExit(1)


def collect_entries(root: str) -> list[tuple[str, bool]]:
    entries: list[tuple[str, bool]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir != ".":
            entries.append((rel_dir, True))
        for name in filenames:
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            entries.append((rel, False))
    # Sorting the full paths keeps parents before children ("blobs" sorts before
    # "blobs/sha256/<digest>") and makes the archive independent of readdir
    # order.
    entries.sort(key=lambda entry: entry[0].encode())
    return entries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_dir", help="BuildKit `type=oci,dest=<dir>` output")
    parser.add_argument("output_tar", help="archive to write")
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        required=True,
        help="fixed mtime for every tar entry (git commit time)",
    )
    args = parser.parse_args()

    if not os.path.isdir(args.source_dir):
        fail(f"source directory not found: {args.source_dir}")
    if not os.path.isfile(os.path.join(args.source_dir, "index.json")):
        fail(f"{args.source_dir} is not an OCI layout (no index.json)")
    if not os.path.isfile(os.path.join(args.source_dir, "oci-layout")):
        fail(f"{args.source_dir} is not an OCI layout (no oci-layout)")

    output_dir = os.path.dirname(os.path.abspath(args.output_tar))
    if not os.path.isdir(output_dir):
        fail(f"output directory does not exist: {output_dir}")

    entries = collect_entries(args.source_dir)
    if not entries:
        fail("layout is empty")

    with open(args.output_tar, "wb") as raw:
        with tarfile.open(
            fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT
        ) as archive:
            for rel, is_dir in entries:
                path = os.path.join(args.source_dir, rel)
                info = archive.gettarinfo(path, arcname=rel)
                if info.islnk() or info.issym():
                    fail(f"refusing to pack symlink/hardlink: {rel}")
                info.mtime = args.source_date_epoch
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                if is_dir:
                    info.type = tarfile.DIRTYPE
                    info.size = 0
                    info.mode = 0o755
                    archive.addfile(info)
                else:
                    if not info.isreg():
                        fail(f"unsupported entry type: {rel}")
                    info.mode = 0o644
                    with open(path, "rb") as handle:
                        archive.addfile(info, handle)

    print(
        f"packed {len(entries)} entries from {args.source_dir} into "
        f"{args.output_tar} (mtime {args.source_date_epoch})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
