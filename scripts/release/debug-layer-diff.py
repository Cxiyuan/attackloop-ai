#!/usr/bin/env python3
"""Explain, file by file, why two OCI layouts of the same image differ.

Diagnostic only: it reads two OCI layout directories produced by
`docker buildx build --output type=oci,dest=...,tar=false` and never writes to
them. Nothing here is part of a release gate; the release gate
(compare_repro.py) compares fingerprints and says *that* an image differs.

The report says, per image and layer: the file count and total size on each side,
then only the paths whose presence, content hash, mode, owner (uid/gid), mtime,
type or link target differ. File contents are hashed, never printed.

Exit status: 0 when every layer is byte-identical, 1 when anything differs, 2 on
a malformed layout. A difference is a finding, not a crash: the caller decides
whether to fail the job.

Usage:
    debug-layer-diff.py --build1 DIR --build2 DIR [--label NAME]
                        [--output FILE] [--max-entries N]
"""

import argparse
import hashlib
import json
import os
import sys
import tarfile

CHUNK = 1024 * 1024


class LayoutError(Exception):
    """A layout the script cannot read; reported as exit status 2."""


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def blob_path(layout, digest):
    algorithm, _, value = digest.partition(":")
    return os.path.join(layout, "blobs", algorithm, value)


def manifest_of(layout):
    """Return (manifest descriptor, manifest dict) for a single-manifest layout."""
    index = read_json(os.path.join(layout, "index.json"))
    manifests = index.get("manifests") or []
    if len(manifests) != 1:
        raise ValueError(
            f"{layout}: index.json lists {len(manifests)} manifests, expected 1"
        )
    descriptor = manifests[0]
    manifest = read_json(blob_path(layout, descriptor["digest"]))
    if "layers" not in manifest:
        raise ValueError(f"{layout}: manifest has no layers")
    return descriptor, manifest


def file_hash(fh):
    digest = hashlib.sha256()
    for chunk in iter(lambda: fh.read(CHUNK), b""):
        digest.update(chunk)
    return digest.hexdigest()


def scan_layer(layout, layer):
    """Map path -> attributes for every entry in one layer tarball."""
    entries = {}
    path = blob_path(layout, layer["digest"])
    with tarfile.open(path, mode="r:*") as archive:
        for member in archive:
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            name = name.rstrip("/")
            if not name:
                continue
            if member.isdir():
                kind, digest, link = "dir", "", ""
            elif member.isreg():
                handle = archive.extractfile(member)
                digest = file_hash(handle) if handle is not None else ""
                kind, link = "file", ""
            elif member.issym():
                kind, digest, link = "symlink", "", member.linkname
            elif member.islnk():
                kind, digest, link = "hardlink", "", member.linkname
            else:
                kind, digest, link = "other", "", ""
            entries[name] = {
                "kind": kind,
                "size": member.size,
                "mode": member.mode,
                "uid": member.uid,
                "gid": member.gid,
                "mtime": member.mtime,
                "hash": digest,
                "link": link,
            }
    return entries


def describe(one, two, attribute):
    if attribute == "size":
        return f"size {one['size']} != {two['size']}"
    if attribute == "hash":
        return f"content sha256 {one['hash'][:16]}… != {two['hash'][:16]}…"
    if attribute == "mode":
        return f"mode {one['mode']:04o} != {two['mode']:04o}"
    if attribute == "owner":
        return f"owner {one['uid']}:{one['gid']} != {two['uid']}:{two['gid']}"
    if attribute == "mtime":
        return f"mtime {one['mtime']} != {two['mtime']}"
    if attribute == "kind":
        return f"type {one['kind']} != {two['kind']}"
    if attribute == "link":
        return f"link {one['link']!r} != {two['link']!r}"
    raise AssertionError(attribute)


def compare_layer(name1, name2, max_entries, out):
    only1 = sorted(set(name1) - set(name2))
    only2 = sorted(set(name2) - set(name1))
    shared = sorted(set(name1) & set(name2))

    buckets = {
        "type differs": [],
        "content differs": [],
        "mode differs": [],
        "owner differs": [],
        "mtime differs": [],
        "link target differs": [],
    }
    for path in shared:
        one, two = name1[path], name2[path]
        if one["kind"] != two["kind"]:
            buckets["type differs"].append(f"{path}: {describe(one, two, 'kind')}")
            continue
        if one["kind"] == "file" and one["hash"] != two["hash"]:
            buckets["content differs"].append(f"{path}: {describe(one, two, 'hash')}")
        if one["kind"] in ("symlink", "hardlink") and one["link"] != two["link"]:
            buckets["link target differs"].append(f"{path}: {describe(one, two, 'link')}")
        if one["mode"] != two["mode"]:
            buckets["mode differs"].append(f"{path}: {describe(one, two, 'mode')}")
        if (one["uid"], one["gid"]) != (two["uid"], two["gid"]):
            buckets["owner differs"].append(f"{path}: {describe(one, two, 'owner')}")
        if one["mtime"] != two["mtime"]:
            buckets["mtime differs"].append(f"{path}: {describe(one, two, 'mtime')}")

    total1 = sum(entry["size"] for entry in name1.values() if entry["kind"] == "file")
    total2 = sum(entry["size"] for entry in name2.values() if entry["kind"] == "file")
    out(f"    entries: {len(name1)} ({total1} bytes) vs {len(name2)} ({total2} bytes)")
    out(f"    only in build 1: {len(only1)}")
    for path in only1[:max_entries]:
        out(f"      - {path}")
    if len(only1) > max_entries:
        out(f"      … {len(only1) - max_entries} more")
    out(f"    only in build 2: {len(only2)}")
    for path in only2[:max_entries]:
        out(f"      + {path}")
    if len(only2) > max_entries:
        out(f"      … {len(only2) - max_entries} more")
    for label, lines in buckets.items():
        if not lines:
            continue
        out(f"    {label}: {len(lines)}")
        for line in lines[:max_entries]:
            out(f"      ~ {line}")
        if len(lines) > max_entries:
            out(f"      … {len(lines) - max_entries} more")
    return (
        not only1
        and not only2
        and not any(buckets.values())
    )


def compare_image(image, build1, build2, max_entries, out):
    out(f"== {image}")
    try:
        descriptor1, manifest1 = manifest_of(build1)
        descriptor2, manifest2 = manifest_of(build2)
    except (OSError, ValueError, KeyError) as exc:
        raise LayoutError(f"{image}: {exc}") from exc

    config1 = manifest1.get("config", {}).get("digest")
    config2 = manifest2.get("config", {}).get("digest")
    layers1 = manifest1["layers"]
    layers2 = manifest2["layers"]
    out(f"  manifest: {descriptor1['digest']}")
    out(f"            {descriptor2['digest']}")
    out(f"  config:   {'same' if config1 == config2 else f'{config1} != {config2}'}")
    out(f"  layers:   {len(layers1)} vs {len(layers2)}")
    if len(layers1) != len(layers2):
        out("  layer count differs: the Dockerfiles produced different images")
        return False

    identical = True
    if config1 != config2:
        identical = False
    for number, (layer1, layer2) in enumerate(zip(layers1, layers2)):
        if layer1["digest"] == layer2["digest"]:
            out(f"  layer[{number}] same  {layer1['digest']}  ({layer1.get('size')} bytes)")
            continue
        identical = False
        out(
            f"  layer[{number}] DIFF  {layer1['digest']} ({layer1.get('size')} bytes)"
            f"\n                     {layer2['digest']} ({layer2.get('size')} bytes)"
        )
        try:
            entries1 = scan_layer(build1, layer1)
            entries2 = scan_layer(build2, layer2)
        except (OSError, tarfile.TarError) as exc:
            out(f"    cannot unpack the layer: {exc}")
            continue
        if compare_layer(entries1, entries2, max_entries, out):
            out("    … layer digests differ but every entry matches (tar header only)")
    return identical


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build1", required=True)
    parser.add_argument("--build2", required=True)
    parser.add_argument("--label", default="image")
    parser.add_argument("--output")
    parser.add_argument("--max-entries", type=int, default=30)
    args = parser.parse_args(argv)

    sink = []
    out = sink.append
    try:
        identical = compare_image(
            args.label, args.build1, args.build2, args.max_entries, out
        )
    except LayoutError as exc:
        print(f"debug-layer-diff: {exc}", file=sys.stderr)
        return 2
    for line in sink:
        print(line)
    verdict = "IDENTICAL" if identical else "DIFFERS"
    print(f"-- {args.label}: {verdict}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write("\n".join(sink) + f"\n-- {args.label}: {verdict}\n")
    return 0 if identical else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
