#!/usr/bin/env bash
# Assemble the flat release directory from the small workflow artifacts.
#
#   assemble-release.sh <binaries-dir> <image-proofs-dir> <sboms-dir> <out-dir>
#
#   binaries-dir       build 1: five target zips (plus build.sh's SHA256SUMS,
#                      which is not copied)
#   image-proofs-dir    build 1 image proofs: <image>.fingerprint.json and
#                      <image>.cyclonedx.json. Only the fingerprints are copied;
#                      the image SBOMs come from the aggregated sboms artifact.
#   sboms-dir          source + six image CycloneDX SBOMs (seven files)
#   out-dir            created from scratch; receives 5 zips + 6 fingerprints
#                      + 7 SBOMs. SHA256SUMS is added by the caller.
#
# No OCI tar is accepted anywhere: the container images enter the release as a
# fingerprint plus an SBOM. The script fails closed on missing, extra or
# duplicate evidence so the path that writes SHA256SUMS and the path that
# publishes cannot silently diverge.
set -euo pipefail

binaries="${1:-}"
proofs="${2:-}"
sboms="${3:-}"
out="${4:-}"
if [ -z "$binaries" ] || [ -z "$proofs" ] || [ -z "$sboms" ] || [ -z "$out" ]; then
  printf 'usage: assemble-release.sh <binaries-dir> <image-proofs-dir> <sboms-dir> <out-dir>\n' >&2
  exit 2
fi
case "$out" in
  "/"|"."|"..") printf 'assemble-release: refusing to clean %s\n' "$out" >&2; exit 2 ;;
esac
for dir in "$binaries" "$proofs" "$sboms"; do
  [ -d "$dir" ] || { printf 'assemble-release: missing input directory %s\n' "$dir" >&2; exit 1; }
done

if [ -n "$(find "$binaries" "$proofs" "$sboms" -name '*.oci.tar' -print -quit)" ]; then
  printf 'assemble-release: an OCI tar is present; images must enter as fingerprint + SBOM\n' >&2
  exit 1
fi

rm -rf -- "$out"
mkdir -p "$out"

cp "$binaries"/*.zip "$out/"
cp "$proofs"/*.fingerprint.json "$out/"
cp "$sboms"/*.cyclonedx.json "$out/"

expected_images=(main worker runner jepa mcp-rea egress-proxy)
for name in "${expected_images[@]}"; do
  [ -f "$out/${name}.fingerprint.json" ] \
    || { printf 'assemble-release: missing fingerprint for %s\n' "$name" >&2; exit 1; }
  [ -f "$out/${name}.cyclonedx.json" ] \
    || { printf 'assemble-release: missing SBOM for %s\n' "$name" >&2; exit 1; }
done
[ -f "$out/source.cyclonedx.json" ] \
  || { printf 'assemble-release: missing source SBOM\n' >&2; exit 1; }

zips="$(find "$out" -maxdepth 1 -name '*.zip' | wc -l | tr -d ' ')"
fingerprints="$(find "$out" -maxdepth 1 -name '*.fingerprint.json' | wc -l | tr -d ' ')"
sbom_count="$(find "$out" -maxdepth 1 -name '*.cyclonedx.json' | wc -l | tr -d ' ')"
tars="$(find "$out" -maxdepth 1 -name '*.oci.tar' | wc -l | tr -d ' ')"
total="$(find "$out" -maxdepth 1 -type f | wc -l | tr -d ' ')"

printf 'release contents: zips=%s fingerprints=%s sboms=%s oci_tars=%s total=%s\n' \
  "$zips" "$fingerprints" "$sbom_count" "$tars" "$total"

[ "$zips" -eq 5 ] || { printf 'assemble-release: expected 5 zips\n' >&2; exit 1; }
[ "$fingerprints" -eq 6 ] || { printf 'assemble-release: expected 6 fingerprints\n' >&2; exit 1; }
[ "$sbom_count" -eq 7 ] || { printf 'assemble-release: expected 7 SBOMs\n' >&2; exit 1; }
[ "$tars" -eq 0 ] || { printf 'assemble-release: OCI tars must not be in the release\n' >&2; exit 1; }
[ "$total" -eq 18 ] || { printf 'assemble-release: expected exactly 18 payload files\n' >&2; exit 1; }
