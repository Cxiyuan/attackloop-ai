#!/usr/bin/env python3
"""Render the GitHub Release body from docs/release-notes-template.md.

The template is the reviewable source of the required sections (version,
upstream baseline, diff summary, dependency changes, known risks, verification
commands). This script fills it from git; it does not contact the network and
does not modify the repository.

Usage (release workflow, tag jobs only):
  python3 scripts/release/render_release_notes.py \
    --version 1.2.3 --tag v1.2.3 --revision "$GITHUB_SHA" \
    --template docs/release-notes-template.md --output release-notes.md
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

UPSTREAM_BASELINE = "ee55769"
# The docs template is updated separately by the integration owner. Keep the
# rendered notes truthful for this pipeline: the OCI tar never leaves the image
# job, so image proof is the fingerprint + SBOM pair. The regex below replaces
# the template's `- Artifacts:` line without touching other template text.
ARTIFACTS_LINE = (
    "- Artifacts: 5 target zips (`linux/amd64`, `linux/arm64`, `darwin/amd64`, "
    "`darwin/arm64`, `windows/amd64`), for each of the 6 images a "
    "`<image>.fingerprint.json` (OCI tar SHA-256 + every manifest/config/layer "
    "and blob digest) and a CycloneDX SBOM, 1 source-tree SBOM, `SHA256SUMS`. "
    "The OCI tar itself is never uploaded: the first dry-run ran into GitHub's "
    "artifact quota with six multi-GB tars, and release assets stay well below "
    "the 2 GiB per-file limit."
)
DEPENDENCY_FILES = [
    "go.mod",
    "go.sum",
    "web/package-lock.json",
    "jepa_service/requirements.lock",
    "requirements-bbot.lock",
    "requirements-bbot-meteorjson.lock",
]
VERIFY_TEMPLATE = """\
- `sha256sum -c SHA256SUMS`
- `gh attestation verify <artifact> --repo {repo}` (one file at a time; works for
  zips, image fingerprint JSON files, SBOM JSON files and SHA256SUMS itself)
- SBOMs are CycloneDX JSON (source tree and each image); each image's
  `<image>.fingerprint.json` carries the OCI tar SHA-256 and every blob digest,
  and no OCI tar is published
- SLSA provenance attestations were created by the `release` workflow from the
  tagged commit; no image was pushed to a registry.
"""

def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_root(),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def git_text(*args: str, fallback: str) -> str:
    result = git(*args)
    if result.returncode != 0 or not result.stdout.strip():
        return fallback
    return result.stdout.strip()


def previous_tag(revision: str) -> str | None:
    result = git("describe", "--tags", "--abbrev=0", "--match", "v*", f"{revision}^")
    if result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    return None


def change_summary(previous: str | None, revision: str) -> str:
    if previous:
        shortstat = git_text(
            "diff", "--shortstat", previous, revision, fallback="(no diffstat available)"
        )
        log = git_text(
            "log", "--oneline", "--no-decorate", "-n", "50", f"{previous}..{revision}",
            fallback="(no commits between the previous tag and this revision)",
        )
        return (
            f"Changes since `{previous}`: {shortstat}\n\n"
            "```\n"
            f"{log}\n"
            "```\n"
        )
    log = git_text(
        "log", "--oneline", "--no-decorate", "-n", "20", revision,
        fallback="(no commit log available)",
    )
    return (
        "No previous `v*` tag was reachable; this is treated as the first release "
        "of this line. The diff gate is the import comparison against upstream "
        f"`{UPSTREAM_BASELINE}` described in docs/RELEASE_GATES.md.\n\n"
        "```\n"
        f"{log}\n"
        "```\n"
    )


def dependency_changes(previous: str | None, revision: str) -> str:
    if not previous:
        listing = "\n".join(f"- `{name}`" for name in DEPENDENCY_FILES)
        return (
            "No previous release tag; no dependency diff can be rendered. The "
            "pinned inputs at this revision are:\n\n"
            f"{listing}\n\n"
            "Review the pins and hashes against docs/RELEASE_GATES.md before "
            "publishing.\n"
        )
    shortstat = git_text(
        "diff", "--stat", previous, revision, "--", *DEPENDENCY_FILES,
        fallback="",
    )
    if not shortstat:
        return (
            f"No changes to `go.mod`/`go.sum`, `web/package-lock.json` or the "
            f"Python lock files between `{previous}` and this revision.\n"
        )
    return (
        f"Changes between `{previous}` and this revision:\n\n"
        "```\n"
        f"{shortstat}\n"
        "```\n\n"
        "Each new or upgraded dependency must carry source, pinned version, "
        "upstream commit/diff and maintainer review in the PR, per "
        "SECURITY_BASELINE.md section 1.\n"
    )


def known_risks(gates_path: Path) -> str:
    try:
        text = gates_path.read_text(encoding="utf-8")
    except OSError as exc:
        return f"Could not read {gates_path}: {exc}. See docs/RELEASE_GATES.md.\n"
    match = re.search(
        r"^## (?:\d+\.\s*)?当前已知阻断项\s*$(.*?)(?=^## |\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    if not match:
        return "See docs/RELEASE_GATES.md (known-blocker section not found).\n"
    body = match.group(1).strip()
    return body + "\n" if body else "None listed in docs/RELEASE_GATES.md.\n"


def verification_commands(repository: str) -> str:
    return VERIFY_TEMPLATE.format(repo=repository)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--template", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--repository", default="Cxiyuan/attackloop-ai")
    parser.add_argument("--gates", default="docs/RELEASE_GATES.md")
    args = parser.parse_args()

    template_path = Path(args.template)
    if not template_path.is_file():
        print(f"render-release-notes: missing template {template_path}", file=sys.stderr)
        return 1
    template = template_path.read_text(encoding="utf-8")
    artifacts_match = re.search(r"^- Artifacts:.*$", template, flags=re.MULTILINE)
    if artifacts_match is None:
        print(
            "render-release-notes: template has no '- Artifacts:' line",
            file=sys.stderr,
        )
        return 1
    # Only correct the old OCI-archive wording. If the integration owner
    # already updated the template, keep their line.
    if "OCI image archives" in artifacts_match.group(0):
        template = template.replace(artifacts_match.group(0), ARTIFACTS_LINE, 1)

    gates_path = Path(args.gates)
    if not gates_path.is_absolute():
        gates_path = repo_root() / gates_path

    previous = previous_tag(args.revision)
    commit_date = git_text(
        "show", "-s", "--format=%cI", args.revision, fallback="(unknown)"
    )
    replacements = {
        "{{VERSION}}": args.version,
        "{{TAG}}": args.tag,
        "{{REVISION}}": args.revision,
        "{{COMMIT_DATE}}": commit_date,
        "{{UPSTREAM_BASELINE}}": UPSTREAM_BASELINE,
        "{{CHANGE_SUMMARY}}": change_summary(previous, args.revision),
        "{{DEPENDENCY_CHANGES}}": dependency_changes(previous, args.revision),
        "{{KNOWN_RISKS}}": known_risks(gates_path),
        "{{VERIFY_COMMANDS}}": verification_commands(args.repository),
    }
    for token, value in replacements.items():
        template = template.replace(token, value)

    leftover = re.findall(r"\{\{[A-Z_]+\}\}", template)
    if leftover:
        print(
            f"render-release-notes: unsubstituted placeholders: {sorted(set(leftover))}",
            file=sys.stderr,
        )
        return 1

    Path(args.output).write_text(template, encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
