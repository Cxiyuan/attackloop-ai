#!/usr/bin/env python3
"""Validate a strict bbot --dry-run -v log for the bbot-recon tool modules.

The Dockerfile runs the dry-run with `set -e` (a non-zero exit fails the build) and
then this checker, which fails the build when:

- the log contains an install attempt, a module setup soft/hard failure, or an
  error/critical record (``Installing``, ``Setup soft-failed``,
  ``Setup hard-failed``, ``[ERRR]``, ``[CRIT]``, ``CRITICAL``), or
- the ``### MODULES ENABLED ###`` table does not contain every module named on
  the command line.

The table is emitted at verbose level, so the dry-run must pass ``-v``. Every
table row is logged as its own record, so rows look like ``[VERB] | <module> |``;
the checker strips that log prefix before matching.

Usage: check-bbot-dry-run.py <log-file> <comma-separated-module-list>
"""

import re
import sys

FAILURE = re.compile(r"Installing|Setup soft-failed|Setup hard-failed|\[ERRR\]|\[CRIT\]|CRITICAL")
ROW = re.compile(r"^(?:\[\w+\]\s+)?\|\s*([a-z0-9_]+)\s+\|")
MARKER = "### MODULES ENABLED ###"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check-bbot-dry-run.py <log-file> <modules>", file=sys.stderr)
        return 2
    path, modules_arg = sys.argv[1], sys.argv[2]
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()

    failures = [line for line in lines if FAILURE.search(line)]
    if failures:
        print("dry-run reported setup failures or error records:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1

    marker = next((i for i, line in enumerate(lines) if MARKER in line), None)
    if marker is None:
        print(f"dry-run log has no {MARKER!r} section (run with -v)", file=sys.stderr)
        return 1

    enabled = set()
    for line in lines[marker + 1 :]:
        match = ROW.match(line)
        if match:
            enabled.add(match.group(1))

    wanted = [name for name in modules_arg.split(",") if name]
    missing = [name for name in wanted if name not in enabled]
    if missing:
        print("requested modules missing from the enabled table: " + ", ".join(missing), file=sys.stderr)
        print("modules in the table: " + ", ".join(sorted(enabled)), file=sys.stderr)
        return 1

    print(f"dry-run ok: {len(wanted)} requested modules enabled; no setup failure or error record")
    return 0


if __name__ == "__main__":
    sys.exit(main())
