# syntax=docker/dockerfile:1.7.0@sha256:dbbd5e059e8a07ff7ea6233b213b36aa516b4c53c645f1817a4dd18b83cbea56
#
# Multi-stage build: `docker compose up -d --build` (or `docker build .`) produces
# the complete image from source. No prebuilt binary in the build context is needed,
# so a fresh `git clone` builds — dist/ is git-ignored and is no longer required.
#
#   frontend (web) -> Go binary with embedded UI (build) -> runtime image
#
# The Go binary is produced by build.sh with the same flags the release workflow's
# binaries job uses, so the image binary and the published release binary come from
# one source.

# ---------------------------------------------------------------- frontend ---
# Pinned to the Node 22 line the CI/release workflows use. On the build platform
# only; the frontend static export is architecture-independent.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS web
# Fixed locale/timezone and npm settings. The npm update check, fund and audit
# output are not part of the image, and a fixed locale keeps generated files
# identical across build hosts.
ENV DEBIAN_FRONTEND=noninteractive TZ=UTC LANG=C.UTF-8 LC_ALL=C.UTF-8 \
    npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
ENV NEXT_TELEMETRY_DISABLED=1
# Node's module compile cache lives in /tmp/node-compile-cache and embeds
# build-host paths, so both build stages disable it and every node/npm RUN below
# also deletes any residue.
ENV NODE_DISABLE_COMPILE_CACHE=1
# Bound every registry fetch: five retries with a 10s..120s backoff and a 120s
# per-request timeout, so a stalled connection fails the step instead of hanging it
# (a release run once sat in `npm ci` for 75 minutes before it was cancelled). The
# same values are passed on the command line below so the build log records them.
ENV npm_config_fetch_retries=5 npm_config_fetch_retry_mintimeout=10000 \
    npm_config_fetch_retry_maxtimeout=120000 npm_config_fetch_timeout=120000
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
# Cache mounts keep npm, Next.js and Go caches between builds, so an update
# recompiles only what changed. They are not part of the image.
#
# timeout(1) caps the whole step; a failure removes node_modules and retries once,
# and a second failure fails the build. Nothing here is skipped or ignored.
RUN --mount=type=cache,target=/root/.npm set -eux; \
    attempt=0; \
    while :; do \
      attempt=$((attempt + 1)); \
      if timeout -k 30 900 npm ci --ignore-scripts --fetch-retries=5 --fetch-retry-mintimeout=10000 --fetch-timeout=120000; then \
        break; \
      fi; \
      rm -rf node_modules; \
      if [ "$attempt" -ge 2 ]; then echo "npm ci failed on attempt $attempt" >&2; exit 1; fi; \
      echo "npm ci failed on attempt $attempt; removed node_modules and retrying" >&2; \
    done; \
    rm -rf /root/.npm/_logs /tmp/node-compile-cache
COPY web/ ./
# Same bound for the Next.js build: 1800s cap, one retry after clearing .next/out.
RUN --mount=type=cache,target=/src/web/.next/cache set -eux; \
    attempt=0; \
    while :; do \
      attempt=$((attempt + 1)); \
      if timeout -k 60 1800 npm run build:static; then \
        break; \
      fi; \
      if [ -d .next ]; then find .next -mindepth 1 -maxdepth 1 ! -name cache -exec rm -rf {} +; fi; \
      rm -rf out; \
      if [ "$attempt" -ge 2 ]; then echo "npm run build:static failed on attempt $attempt" >&2; exit 1; fi; \
      echo "npm run build:static failed on attempt $attempt; cleared .next (except the cache mount) and out and retrying" >&2; \
    done; \
    rm -rf /root/.npm/_logs /tmp/node-compile-cache

# ------------------------------------------------------------- Go binary ---
# Pinned to the exact Go release go.mod requires. The official image sets
# GOTOOLCHAIN=local, so a floating 1.26 tag that lags go.mod fails the build;
# bump this together with the go line in go.mod. The binary is CGO-free, so this
# stage runs on the build platform and cross-compiles to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build
# Fixed locale/timezone for the same reason as the web stage.
ENV DEBIAN_FRONTEND=noninteractive TZ=UTC LANG=C.UTF-8 LC_ALL=C.UTF-8
WORKDIR /src
COPY go.mod go.sum ./
# go mod download reaches the Go module proxy; cap it so a stalled fetch fails fast.
RUN timeout -k 30 1200 go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
ARG ARTEX_REVISION=
ARG TARGETOS
ARG TARGETARCH
# Same flags as the release binaries job (ARTEX_COMPRESS=0, -trimpath,
# -X main.version), driven through build.sh so there is one build path.
RUN --mount=type=cache,target=/root/.cache/go-build \
    ARTEX_SKIP_FRONTEND=1 \
    ARTEX_SKIP_NPM_CI=1 \
    ARTEX_COMPRESS=0 \
    ARTEX_OUTPUT=/out/artex \
    ARTEX_BUILD_VERSION="${ARTEX_VERSION}" \
    ARTEX_REVISION="${ARTEX_REVISION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"

# ------------------------------------------------------- third-party tools ---
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries, staged
# on the build platform and copied into /usr/local/bin of the runtime image so hunt
# workers can run them directly through their Bash tool. Versions pinned per tool;
# upgrade deliberately.
#
# Every archive is verified against a SHA-256 written down here, per asset and per
# architecture, not against the *_checksums.txt of its own GitHub release. Checking
# against that file catches a corrupted or swapped download and a moved tag, but the
# digest and the artifact it describes come from the same publisher and the same
# release: a replacement asset and a replacement checksums file agree with each
# other and the build passes. Pinning the digest here moves that decision out of the
# build, so a swapped asset fails unless the diff that swaps it also changes the
# digest a reviewer reads.
#
# Cost: a version bump is now three edits (the version ARG and the two digests), and
# a publisher re-uploading an asset under the same tag breaks the build until the
# digest is bumped on purpose. That is the trade: the build stops trusting the
# channel it downloads from.
#
# sqlmap has no release binaries: it is a shallow clone of a pinned tag, checked
# against the expected commit, which is the same idea.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS tools
# Fixed locale/timezone and a non-interactive apt frontend: no prompt text or
# translation is written into the image, so a rebuild renders identical files.
ENV DEBIAN_FRONTEND=noninteractive TZ=UTC LANG=C.UTF-8 LC_ALL=C.UTF-8
ARG TARGETARCH
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG HTTPX_VERSION=v1.12.0
ARG HTTPX_SHA256_AMD64=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG HTTPX_SHA256_ARM64=fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e
ARG SUBFINDER_VERSION=v2.17.0
ARG SUBFINDER_SHA256_AMD64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_ARM64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
ARG KATANA_VERSION=v1.8.0
ARG KATANA_SHA256_AMD64=cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2
ARG KATANA_SHA256_ARM64=80e269210727a855511ffac8dfb01297b2344742acec71a35e8ba4a67a90f0f2
ARG FFUF_VERSION=v2.3.0
ARG FFUF_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG FFUF_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8
ARG DALFOX_VERSION=v3.2.4
ARG DALFOX_SHA256_AMD64=c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2
ARG DALFOX_SHA256_ARM64=fd56b0b7da2d06868cd73b504f41d21314629feffcd5bdc97718db1c9dd2fa70
# bbot-recon module tools, at the versions bbot 3.1.0's modules pin by default
# (gowitness 3.1.1, fingerprintx 1.1.4, legba 1.1.1). Every asset is pinned by
# byte size and SHA-256 per architecture. gowitness publishes a raw binary; the
# other two are tarballs.
ARG GOWITNESS_VERSION=3.1.1
ARG GOWITNESS_BYTES_AMD64=48738488
ARG GOWITNESS_SHA256_AMD64=57b3188e24782c27fdf72493ce599537efd3187d03b80f8afe733c72d68c5517
ARG GOWITNESS_BYTES_ARM64=46989496
ARG GOWITNESS_SHA256_ARM64=a24284b4df4ea94a34edc55232b5d102555dcd01c73b1eb950ac4e304f753784
ARG FINGERPRINTX_VERSION=1.1.4
ARG FINGERPRINTX_BYTES_AMD64=3177115
ARG FINGERPRINTX_SHA256_AMD64=28be7f208fcef4fa58a37cec4ab09a520551235b27304efc6b2719a162350512
ARG FINGERPRINTX_BYTES_ARM64=2925833
ARG FINGERPRINTX_SHA256_ARM64=00540e8f7cc5f0d7ab22a4108869946af47322458dd630b77dfb377a95b600d8
ARG LEGBA_VERSION=1.1.1
ARG LEGBA_BYTES_AMD64=12600422
ARG LEGBA_SHA256_AMD64=7a01c975e5329e8f819ca552b9b734102ffbd30f1b6f7739b1cf1108a22eb096
ARG LEGBA_BYTES_ARM64=11832107
ARG LEGBA_SHA256_ARM64=dd50d37f1d6d7c4e64460816b46d5790223c6a4583fa2230da7bd506f272d9e0
ARG SQLMAP_VERSION=1.9.9
ARG SQLMAP_COMMIT=cceda39208b5aad478de2c3f731df4239d9881f6
# Every apt fetch in this file goes through one fixed snapshot.debian.org timestamp
# (2026-12-27T00:00:00Z), not the live mirrors: all three suites resolve to the
# versions the archive held at that instant, so a rebuild installs the same packages
# even after a mirror push. check-valid-until=no is required for archived Release
# files; their signatures are still verified against the archive keyring. Bump the
# timestamp deliberately, after checking the Release files at the new timestamp.
# Each apt RUN below ends by deleting /var/cache/ldconfig/aux-cache. ldconfig
# builds that cache by walking the library directories in readdir order, so two
# builds of the same package set write different bytes; it is a pure cache, and
# the loader falls back to its default search paths when it is gone. The same runs
# also delete /etc/machine-id and /var/lib/dbus/machine-id: a dbus/systemd postinst
# generates a random id during apt, images must not ship one, and systemd treats an
# absent or empty id as uninitialized and generates it on first boot.
RUN set -eux; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; \
    printf '%s\n' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261227T000000Z bookworm main' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261227T000000Z bookworm-updates main' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261227T000000Z bookworm-security main' \
      > /etc/apt/sources.list; \
    timeout -k 30 600 apt-get update; \
    timeout -k 30 1800 apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 curl=7.88.1-10+deb12u15 \
      git=1:2.39.5-0+deb12u3 unzip=6.0-28+deb12u1; \
    rm -rf /var/log/apt/* /var/log/dpkg.log /var/log/alternatives.log \
           /var/lib/apt/lists/* /var/cache/apt/archives/* /var/lib/apt/extended_states; \
    rm -f /var/cache/ldconfig/aux-cache; \
    rm -f /etc/machine-id /var/lib/dbus/machine-id
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) PD_ARCH=amd64; FFUF_ARCH=amd64; DALFOX_ARCH=x86_64; LEGBA_ARCH=x86_64; \
             NUCLEI_SUM="$NUCLEI_SHA256_AMD64"; HTTPX_SUM="$HTTPX_SHA256_AMD64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_AMD64"; KATANA_SUM="$KATANA_SHA256_AMD64"; \
             FFUF_SUM="$FFUF_SHA256_AMD64"; DALFOX_SUM="$DALFOX_SHA256_AMD64"; \
             GOWITNESS_SUM="$GOWITNESS_SHA256_AMD64"; GOWITNESS_BYTES="$GOWITNESS_BYTES_AMD64"; \
             FINGERPRINTX_SUM="$FINGERPRINTX_SHA256_AMD64"; FINGERPRINTX_BYTES="$FINGERPRINTX_BYTES_AMD64"; \
             LEGBA_SUM="$LEGBA_SHA256_AMD64"; LEGBA_BYTES="$LEGBA_BYTES_AMD64" ;; \
      arm64) PD_ARCH=arm64; FFUF_ARCH=arm64; DALFOX_ARCH=aarch64; LEGBA_ARCH=arm64; \
             NUCLEI_SUM="$NUCLEI_SHA256_ARM64"; HTTPX_SUM="$HTTPX_SHA256_ARM64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_ARM64"; KATANA_SUM="$KATANA_SHA256_ARM64"; \
             FFUF_SUM="$FFUF_SHA256_ARM64"; DALFOX_SUM="$DALFOX_SHA256_ARM64"; \
             GOWITNESS_SUM="$GOWITNESS_SHA256_ARM64"; GOWITNESS_BYTES="$GOWITNESS_BYTES_ARM64"; \
             FINGERPRINTX_SUM="$FINGERPRINTX_SHA256_ARM64"; FINGERPRINTX_BYTES="$FINGERPRINTX_BYTES_ARM64"; \
             LEGBA_SUM="$LEGBA_SHA256_ARM64"; LEGBA_BYTES="$LEGBA_BYTES_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out; \
    fetch() { base="$1"; asset="$2"; want="$3"; name="$4"; want_bytes="${5:-}"; \
      rm -rf /tmp/t; mkdir -p /tmp/t/x; \
      curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 30 --max-time 900 "$base/$asset" -o "/tmp/t/$asset"; \
      if [ -n "$want_bytes" ]; then \
        got_bytes="$(wc -c < "/tmp/t/$asset" | tr -d ' ')"; \
        if [ "$got_bytes" != "$want_bytes" ]; then echo "size mismatch for $asset: want $want_bytes got $got_bytes" >&2; exit 1; fi; \
      fi; \
      if [ -z "$want" ]; then echo "no pinned digest for $asset" >&2; exit 1; fi; \
      got="$(sha256sum "/tmp/t/$asset" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
      case "$asset" in *.zip) unzip -q "/tmp/t/$asset" -d /tmp/t/x ;; *) tar -xzf "/tmp/t/$asset" -C /tmp/t/x ;; esac; \
      find /tmp/t/x -type f -name "$name" -exec install -m 0755 {} /out/ \; ; \
      [ -x "/out/$name" ] || { echo "$name not found in $asset" >&2; exit 1; }; \
      rm -rf /tmp/t; }; \
    fetch_raw() { url="$1"; want="$2"; name="$3"; want_bytes="$4"; \
      rm -rf /tmp/t; mkdir -p /tmp/t; \
      curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 30 --max-time 900 "$url" -o "/tmp/t/$name"; \
      if [ -z "$want" ]; then echo "no pinned digest for $name" >&2; exit 1; fi; \
      got_bytes="$(wc -c < "/tmp/t/$name" | tr -d ' ')"; \
      if [ "$got_bytes" != "$want_bytes" ]; then echo "size mismatch for $name: want $want_bytes got $got_bytes" >&2; exit 1; fi; \
      got="$(sha256sum "/tmp/t/$name" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $name: want $want got $got" >&2; exit 1; fi; \
      install -m 0755 "/tmp/t/$name" /out/; \
      [ -x "/out/$name" ] || { echo "$name not installed" >&2; exit 1; }; \
      rm -rf /tmp/t; }; \
    gh="https://github.com"; \
    fetch "$gh/projectdiscovery/nuclei/releases/download/$NUCLEI_VERSION" \
      "nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" "$NUCLEI_SUM" nuclei; \
    fetch "$gh/projectdiscovery/httpx/releases/download/$HTTPX_VERSION" \
      "httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" "$HTTPX_SUM" httpx; \
    fetch "$gh/projectdiscovery/subfinder/releases/download/$SUBFINDER_VERSION" \
      "subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" "$SUBFINDER_SUM" subfinder; \
    fetch "$gh/projectdiscovery/katana/releases/download/$KATANA_VERSION" \
      "katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" "$KATANA_SUM" katana; \
    fetch "$gh/ffuf/ffuf/releases/download/$FFUF_VERSION" \
      "ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" "$FFUF_SUM" ffuf; \
    fetch "$gh/hahwul/dalfox/releases/download/$DALFOX_VERSION" \
      "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" "$DALFOX_SUM" dalfox; \
    fetch "$gh/praetorian-inc/fingerprintx/releases/download/v${FINGERPRINTX_VERSION}" \
      "fingerprintx_${FINGERPRINTX_VERSION}_linux_${PD_ARCH}.tar.gz" "$FINGERPRINTX_SUM" fingerprintx "$FINGERPRINTX_BYTES"; \
    fetch "$gh/evilsocket/legba/releases/download/${LEGBA_VERSION}" \
      "legba-${LEGBA_VERSION}-linux-${LEGBA_ARCH}.tar.gz" "$LEGBA_SUM" legba "$LEGBA_BYTES"; \
    fetch_raw "$gh/sensepost/gowitness/releases/download/${GOWITNESS_VERSION}/gowitness-${GOWITNESS_VERSION}-linux-${PD_ARCH}" \
      "$GOWITNESS_SUM" gowitness "$GOWITNESS_BYTES"; \
    timeout -k 30 900 git clone --quiet --depth 1 --branch "$SQLMAP_VERSION" https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    commit="$(git -C /opt/sqlmap rev-parse HEAD)"; \
    if [ "$commit" != "$SQLMAP_COMMIT" ]; then echo "sqlmap commit mismatch: want $SQLMAP_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/sqlmap/.git

# -------------------------------------------------------- nuclei templates ---
# nuclei ships no templates in the binary: on first run it clones
# projectdiscovery/nuclei-templates into $HOME/nuclei-templates. Where the process
# cannot reach github.com that install fails softly — it logs "nuclei-templates are
# not installed, installing...", then "no templates found in path", and exits 0, so a
# scan starts with an empty template set and looks like a broken tool. That is the
# normal case behind an egress allowlist, and the case for every agent-run scan: the
# executor's HOME is /app/data/exec-home, not the root-owned home the image is
# built with. Bake the set at a fixed path instead, and point nuclei at it with
# NUCLEI_TEMPLATES_DIR in the runtime stage, so the lookup does not depend on HOME or
# on which user the process runs as. Tag and commit are both pinned and asserted: a
# moved tag fails the build rather than silently changing the template set.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.1
ARG NUCLEI_TEMPLATES_COMMIT=79fb682760ab3d5b0e22afbb44709353cbebf023
RUN set -eux; \
    timeout -k 30 900 git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_VERSION" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates; \
    commit="$(git -C /opt/nuclei-templates rev-parse HEAD)"; \
    if [ "$commit" != "$NUCLEI_TEMPLATES_COMMIT" ]; then echo "nuclei-templates commit mismatch: want $NUCLEI_TEMPLATES_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/nuclei-templates/.git; \
    count="$(find /opt/nuclei-templates -name '*.yaml' | wc -l)"; \
    echo "baked nuclei templates: $count"; \
    test "$count" -gt 10000

# ---------------------------------------------------------------- runtime ---
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
# Fixed locale/timezone, non-interactive apt, no Python bytecode writes and no
# npm notifier/fund/audit output: all of it would otherwise be build-host or
# build-day specific. PYTHONDONTWRITEBYTECODE also keeps later imports in the
# image from creating __pycache__ inside the locked layer.
ENV DEBIAN_FRONTEND=noninteractive TZ=UTC LANG=C.UTF-8 LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false \
    NODE_DISABLE_COMPILE_CACHE=1
ARG TARGETARCH
# Same fixed snapshot as the tools stage. Every direct package is pinned to the
# version that snapshot's Packages indexes list (bookworm main/updates/security).
# chromium serves bbot's gowitness module; masscan and medusa are the bbot tools
# the Debian packages provide. medusa is 2.2-7+b1, older than the module's ansible
# default (git tag 2.3), but it ships the self-contained snmp.mod and accepts the
# VERSION/SEND_DELAY/ACCESS/TIMEOUT parameters the module uses (v1/2C); a real SNMP
# scan is still the only end-to-end confirmation. make, gcc, p7zip-full, libssl-dev
# and openssl satisfy bbot's own core-dependency check, so even a --no-deps dry-run
# finds nothing to install; the rest of the additions are Playwright 1.65.1's
# Debian 12 install-deps set, so `playwright install chromium` runs without
# --with-deps and resolves nothing at build time. Build-host-specific caches are
# removed at the end of the RUN: /var/cache/fontconfig/* (fc-cache embeds the
# mtimes of the fonts-* directories above; the directory itself stays) and
# /var/cache/ldconfig/aux-cache (readdir-ordered, see above). /etc/ld.so.cache is
# kept on purpose: it is a library-name/path index with no timestamps, regenerated
# deterministically by ldconfig from this fixed package set, and removing it would
# only risk runtime library resolution.
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) SSHPASS="sshpass=1.09-1+b1" ;; \
      arm64) SSHPASS="sshpass=1.09-1" ;; \
      *) echo "unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; \
    printf '%s\n' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261227T000000Z bookworm main' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261227T000000Z bookworm-updates main' \
      'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261227T000000Z bookworm-security main' \
      > /etc/apt/sources.list; \
    timeout -k 30 600 apt-get update; \
    timeout -k 30 1800 apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 ripgrep=13.0.0-4+b2 curl=7.88.1-10+deb12u15 \
      wget=1.21.3-1+deb12u1 vim=2:9.0.1378-2+deb12u2 git=1:2.39.5-0+deb12u3 \
      jq=1.6-2.1+deb12u3 unzip=6.0-28+deb12u1 xz-utils=5.4.1-1+deb12u2 \
      dnsutils=1:9.18.49-1~deb12u3 iputils-ping=3:20221126-1+deb12u1 \
      netcat-openbsd=1.219-1 inetutils-telnet=2:2.4-2+deb12u3 whois=5.5.17 \
      nmap=7.93+dfsg1-1 arp-scan=1.10.0-2 arping=2.23-1 fping=5.1-1 iproute2=6.1.0-3 \
      netdiscover=0.10-3 net-tools=2.10-0.1+deb12u2 nfs-common=1:2.6.2-4+deb12u1 \
      python3-impacket=0.10.0-4 python3-paramiko=2.12.0-2 python3-scapy=2.5.0+dfsg-2 \
      rpcbind=1.2.6-6+b1 sqlite3=3.40.1-2+deb12u2 xxd=2:9.0.1378-2+deb12u2 \
      hashcat=6.2.6+ds1-1+b1 hydra=9.4-1 john=1.9.0-2 ncrack=0.7+debian-4 \
      medusa=2.2-7+b1 masscan=2:1.3.2+ds1-1 \
      openssh-client=1:9.2p1-2+deb12u10 ssh-audit=2.5.0-1 \
      make=4.3-4.1 gcc=4:12.2.0-3 p7zip-full=16.02+really26.02+dfsg-0+deb12u1 \
      libssl-dev=3.0.22-1~deb12u2 openssl=3.0.22-1~deb12u2 \
      chromium=156.0.8078.159-1~deb12u1 xvfb=2:21.1.7-3+deb12u13 \
      fonts-noto-color-emoji=2.042-0+deb12u1 fonts-unifont=1:15.0.01-2 \
      libfontconfig1=2.14.1-4 libfreetype6=2.12.1+dfsg-5+deb12u4 \
      xfonts-scalable=1:1.0.3-1.3 fonts-liberation=1:1.07.4-11 \
      fonts-ipafont-gothic=00303-23 fonts-wqy-zenhei=0.9.45-8 \
      fonts-tlwg-loma-otf=1:0.7.3-1 fonts-freefont-ttf=20120503-10 \
      libasound2=1.2.8-1+b1 libatk-bridge2.0-0=2.46.0-5 libatk1.0-0=2.46.0-5 \
      libatspi2.0-0=2.46.0-5 libcairo2=1.16.0-7 libcups2=2.4.2-3+deb12u11 \
      libdbus-1-3=1.14.10-1~deb12u2 libdrm2=2.4.114-1+b1 libgbm1=22.3.6-1+deb12u2 \
      libglib2.0-0=2.74.6-2+deb12u9 libnspr4=2:4.35-1 libnss3=2:3.87.1-1+deb12u4 \
      libpango-1.0-0=1.50.12+ds-1 libx11-6=2:1.8.4-2+deb12u2 libxcb1=1.15-1 \
      libxcomposite1=1:0.4.5-1 libxdamage1=1:1.1.6-1 libxext6=2:1.3.4-1+b1 \
      libxfixes3=1:6.0.0-2 libxkbcommon0=1.5.0-1 libxrandr2=2:1.5.2-2+b1 \
      "$SSHPASS"; \
    rm -rf /var/log/apt/* /var/log/dpkg.log /var/log/alternatives.log \
           /var/lib/apt/lists/* /var/cache/apt/archives/* /var/lib/apt/extended_states; \
    rm -rf /var/cache/fontconfig/*; \
    rm -f /var/cache/ldconfig/aux-cache; \
    rm -f /etc/machine-id /var/lib/dbus/machine-id
# Python packages needed by agent-generated scripts. Installed from a fully hashed
# lock: every direct and transitive package is pinned with == and a SHA-256 in
# requirements-runtime.lock, and --require-hashes makes pip refuse anything that is
# not in the file. The lock covers CPython 3.12 wheels for linux/amd64 and arm64.
COPY requirements-runtime.lock /tmp/requirements-runtime.lock
RUN timeout -k 30 1800 pip install --no-cache-dir --no-compile --only-binary=:all: --break-system-packages --require-hashes \
      -r /tmp/requirements-runtime.lock \
    && rm -f /tmp/requirements-runtime.lock \
    && rm -rf /root/.cache/pip /tmp/pip-* \
    && find /usr/local/lib/python3.12/site-packages -name __pycache__ -type d -prune -exec rm -rf {} +
# Node 22 from the official nodejs.org tarball: bookworm's apt nodejs is 18,
# Playwright requires >=20, and 20 is end-of-life. 22 matches the CI and release
# workflows. Verified against a digest pinned here rather than against the fetched
# SHASUMS256.txt, for the reason given at the tools stage.
ARG NODE_VERSION=22.23.4
ARG NODE_SHA256_AMD64=1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce
ARG NODE_SHA256_ARM64=6287aa46b6c375d816e63ae66d024fbbfd70404825aabdfdf898a970871d2f4b
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) NODE_ARCH=x64; want="$NODE_SHA256_AMD64" ;; \
      arm64) NODE_ARCH=arm64; want="$NODE_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://nodejs.org/dist/v${NODE_VERSION}"; \
    asset="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 30 --max-time 900 "$base/$asset" -o "/tmp/$asset"; \
    [ -n "$want" ] || { echo "no pinned digest for $asset" >&2; exit 1; }; \
    got="$(sha256sum "/tmp/$asset" | cut -d' ' -f1)"; \
    if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
    tar -xJf "/tmp/$asset" -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f "/tmp/$asset"; \
    node --version; npm --version; \
    rm -rf /tmp/node-compile-cache
# Pinned, checksum-verified recon binaries and the sqlmap checkout from the tools stage,
# plus the baked nuclei template set (see the tools stage for why it is baked).
COPY --from=tools /out/ /usr/local/bin/
COPY --from=tools /opt/sqlmap /opt/sqlmap
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
# Bundled ffuf wordlists (curated, offline-first): the agent gets a working
# -w path with no download at runtime, which would fail under an egress
# allowlist. Same files as ./wordlists/ in the checkout and release zips.
COPY wordlists/ /opt/wordlists/
# Read by nuclei in preference to $HOME/nuclei-templates, so root and the executor
# resolve the same set. The directory stays root-owned and world-readable; scans
# never need to write to it. The second variable keeps the set frozen: without it a
# start with network access runs the routine template update against the public
# repository, which rewrites the baked tree (and, on a slow link, adds tens of MB to
# the writable layer for a result the bake already provides).
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true \
    WORDLISTS_DIR=/opt/wordlists \
    FFUF_WORDLISTS_DIR=/opt/wordlists
# -duc is what keeps this a check rather than an update: `nuclei -tl` runs the
# automatic nuclei/templates update check first, so it could replace the pinned set
# with the latest release inside the layer we are about to inspect. The RUN ends by
# deleting the per-run state these version checks write (random /tmp/nuclei* dirs,
# the nuclei index cache, ffuf's autocalibration data, httpx's config) plus node's
# compile cache; nothing later in the image calls these tools.
RUN set -eux; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    nuclei -version >/dev/null; httpx -version; subfinder -version; katana -version; \
    ffuf -V >/dev/null; dalfox --version >/dev/null; sqlmap --version >/dev/null; \
    templates="$(nuclei -tl -silent -duc | wc -l)"; \
    echo "nuclei templates visible at build time: $templates"; \
    test "$templates" -gt 10000; \
    echo "bundled wordlists:"; ls -l /opt/wordlists/; \
    test -f /opt/wordlists/common.txt; \
    test -f /opt/wordlists/api.txt; \
    test -f /opt/wordlists/subdomains.txt; \
    test -f /opt/wordlists/params.txt; \
    wc -l /opt/wordlists/*.txt; \
    rm -rf /tmp/node-compile-cache /tmp/nuclei* /root/.cache/nuclei /root/.config/ffuf /root/.config/httpx

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as ARTEX; standalone CLI dependency, not linked code). Own venv to
# isolate it from the image python, installed from fully hashed locks for CPython
# 3.12: requirements-bbot.lock (the base install plus the setuptools/wheel build
# backend for wordninja, its only sdist), requirements-bbot-meteorjson.lock, and
# requirements-bbot-modules.lock (the pip closure of every module's deps_pip,
# generated from bbot 3.1.0's own metadata, plus the setuptools backend for
# pluginbase). All three install with --no-build-isolation after their backend is
# installed with --no-deps, so pip never downloads an unhashed build dependency.
# Module pip dependencies are no longer resolved during the build or by a scan:
# the module lock pins them, the assertion below fails if a module declares a pip
# dependency the lock did not install, and scans run with --no-deps under an
# egress allowlist.
#
# /usr/local/bin/bbot is a wrapper, not a symlink: it pins
# BBOT_SHARED_DEPS_DIR=/opt/bbot-deps and ignores an inherited value. Agent scans
# run as the executor, whose HOME is a runtime volume, so bbot's default $HOME-based
# tools dir would not contain the tools baked into this image. The fixed shared dir
# lets the retirejs module resolve its Node/retire layout
# (/opt/bbot-deps/tools/node and retirejs) and gives every scan the same
# tools/cache/temp tree; pinning it also keeps a scan from pointing bbot's deps home
# at a directory the executor can write. /opt/bbot-deps is owned root:10001 (the
# default executor gid); a custom -exec-gid needs that ownership adjusted.
#
# The image-owned inputs of that wrapper (bbot.yml, merge-bbot-config.py and the
# generated bbot-cli-options.txt) live in /opt/bbot-config, which is root:root 0755:
# /opt/bbot-deps has to stay group-writable for cache/temp/tools, so a config or
# merger file there could be replaced by the executor: a merger that writes nothing
# would leave scans reading the upstream module URLs, and a config without the image
# keys would restore the upstream SecLists/retire.js paths. A replaced option table
# is the least dangerous of the three (an unknown flag is refused, so it degrades to
# refusals rather than a bypass) but it is the same trust boundary. The data RUN
# asserts the modes below.
#
# The wrapper (scripts/release/bbot-wrapper.sh, installed as /usr/local/bin/bbot)
# deep-merges /opt/bbot-config/bbot.yml into the scan HOME's
# ~/.config/bbot/bbot.yml on every invocation: the image-owned keys under
# modules.gowitness/medusa/legba plus the image's top-level `deps` key, with the rest
# of the operator's config preserved, so executor-run scans and upgraded deployments
# read the baked module config (local SecLists/retire.js data paths) instead of the
# upstream URLs. A failed merge is fail-closed. For dependencies the wrapper refuses
# --install-all-deps/--force-deps/--retry-deps, always passes --no-deps and appends
# `deps.behavior=disable` as the last config value (bbot's installer runs
# install_core_deps() before it looks at deps.behavior, so the flags themselves must
# never reach it). It classifies every argument against
# /opt/bbot-config/bbot-cli-options.txt, the exact option table generated below
# by scripts/release/bbot-cli-options.py, and refuses any spelling argparse would
# resolve invisibly (--in, --force-, --confi, -vc) instead of passing it on. The
# installed nuclei module is
# patched (with source-text assertions) to reuse the baked pinned
# /opt/nuclei-templates tree rather than run an unpinned
# `nuclei -update-templates`, and retirejs is patched to read the baked
# jsrepository-v4.json. The dry-run RUNs after the data install are strict: a
# Setup soft/hard failure, an [ERRR]/[CRIT] record, or a module missing from the
# enabled table fails the build even when bbot exits 0 (the checker is the gate),
# and one RUN has no network at all to prove the data paths are local.
#
# orjson <= 3.13.0 is unpatched (CVE-2026-111182, CVE-2026-111186,
# CVE-2026-111189). Trail of Bits' meteorjson fork keeps the 3.13 API and fixes
# the reported flaws; meteorjson-orjson installs a .pth import hook so bbot's
# `import orjson` resolves to meteorjson. orjson itself is removed after the locked
# installs; the assertion below fails the build if the hook is not in effect.
ARG BBOT_VERSION=3.1.0
# The scan modules both strict dry-runs request. It is an ARG so the two RUNs
# below cannot drift apart. portscan is deliberately absent: it watches DNS_NAME
# and the throwaway dry-run config disables DNS (see
# deploy/bbot/dry-run-overrides.yml). The masscan binary itself is asserted by the
# command -v checks above.
ARG BBOT_DRY_RUN_MODULES=wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs,fingerprintx,legba,medusa,nuclei
COPY requirements-bbot.lock /tmp/requirements-bbot.lock
COPY requirements-bbot-meteorjson.lock /tmp/requirements-bbot-meteorjson.lock
COPY requirements-bbot-modules.lock /tmp/requirements-bbot-modules.lock
COPY scripts/release/assert-bbot-module-deps.py /tmp/assert-bbot-module-deps.py
COPY scripts/release/install-bbot-modules.sh /tmp/install-bbot-modules.sh
COPY scripts/release/install-bbot-base.sh /tmp/install-bbot-base.sh
COPY scripts/release/patch-bbot-modules.py /tmp/patch-bbot-modules.py
COPY scripts/release/check-bbot-dry-run.py /tmp/check-bbot-dry-run.py
COPY scripts/release/check-bbot-dns-disabled-modules.py /tmp/check-bbot-dns-disabled-modules.py
COPY scripts/release/bbot-cache-preserve.sh /tmp/bbot-cache-preserve.sh
COPY scripts/release/merge-bbot-config.py /opt/bbot-config/merge-bbot-config.py
COPY scripts/release/bbot-wrapper.sh /usr/local/bin/bbot
COPY scripts/release/bbot-cli-options.py /tmp/bbot-cli-options.py
# arm64: retirejs's module source still names the x86-64 Node archive for its
# ansible path; patch it to arm64 so a future forced repair fetches the right one.
# The build itself installs no ansible/common tool downloads; chromium comes from
# the pinned apt package installed earlier in this stage.
RUN set -eux; \
    python -m venv /opt/bbot; \
    timeout -k 60 3600 sh /tmp/install-bbot-base.sh /opt/bbot/bin/python /tmp/requirements-bbot.lock; \
    timeout -k 30 900 /opt/bbot/bin/pip install --no-cache-dir --no-compile --require-hashes --no-build-isolation -r /tmp/requirements-bbot-meteorjson.lock; \
    timeout -k 30 1800 sh /tmp/install-bbot-modules.sh /opt/bbot/bin/python /tmp/requirements-bbot-modules.lock; \
    /opt/bbot/bin/python -c 'import importlib.metadata as m; assert m.version("wordninja") == "2.0.0"; assert m.version("pluginbase") == "1.0.1"; assert m.version("setuptools") == "84.2.1"; assert m.version("wheel") == "0.48.0"'; \
    rm -f /tmp/requirements-bbot.lock /tmp/requirements-bbot-meteorjson.lock /tmp/requirements-bbot-modules.lock /tmp/install-bbot-modules.sh /tmp/install-bbot-base.sh; \
    rm -rf /root/.cache/pip /tmp/pip-*; \
    find /opt/bbot -name __pycache__ -type d -prune -exec rm -rf {} +; \
    install -d -o 0 -g 10001 -m 0775 /opt/bbot-deps /opt/bbot-deps/tools /opt/bbot-deps/cache /opt/bbot-deps/temp /opt/bbot-deps/lib; \
    /opt/bbot/bin/python /tmp/patch-bbot-modules.py; \
    rm -f /tmp/patch-bbot-modules.py; \
    install -d -o 0 -g 10001 -m 0775 /opt/bbot-deps/tools/nuclei-state; \
    ln -sfn /opt/nuclei-templates /opt/bbot-deps/tools/nuclei-state/templates; \
    /opt/bbot/bin/python -c 'import bbot, sys; assert bbot.__version__ == sys.argv[1], bbot.__version__' "$BBOT_VERSION"; \
    /opt/bbot/bin/python /tmp/assert-bbot-module-deps.py; \
    rm -f /tmp/assert-bbot-module-deps.py; \
    install -d -o 0 -g 0 -m 0755 /opt/bbot-config; \
    /opt/bbot/bin/python /tmp/bbot-cli-options.py > /opt/bbot-config/bbot-cli-options.txt; \
    rm -f /tmp/bbot-cli-options.py; \
    chmod 0644 /opt/bbot-config/bbot-cli-options.txt; \
    test -s /opt/bbot-config/bbot-cli-options.txt; \
    grep -Fxq -- '--config' /opt/bbot-config/bbot-cli-options.txt; \
    grep -Fxq -- '--no-deps' /opt/bbot-config/bbot-cli-options.txt; \
    grep -Fxq -- '--install-all-deps' /opt/bbot-config/bbot-cli-options.txt; \
    grep -Fxq -- '--no-color' /opt/bbot-config/bbot-cli-options.txt; \
    grep -Fxq -- '-om' /opt/bbot-config/bbot-cli-options.txt; \
    grep -Fxq -- '-n' /opt/bbot-config/bbot-cli-options.txt; \
    chmod 0755 /usr/local/bin/bbot; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      bbot_dir="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.dirname(bbot.__file__))')"; \
      sed -i 's/linux-x64/linux-arm64/g' "$bbot_dir/modules/retirejs.py"; \
    fi; \
    /opt/bbot/bin/bbot --version >/dev/null; \
    /opt/bbot/bin/pip uninstall -y orjson; \
    /opt/bbot/bin/python -c 'import orjson, meteorjson; assert orjson is meteorjson, orjson.__file__'; \
    rm -rf /root/.bbot /root/.config/bbot /root/.cache/bbot; \
    rm -rf /opt/bbot-deps/cache/* /opt/bbot-deps/temp/* \
           /opt/bbot-deps/tools/nuclei-templates.lock \
           /opt/bbot-deps/tools/sudo_askpass.py \
           /opt/bbot-deps/tools/nuclei-state/config /opt/bbot-deps/tools/nuclei-state/cache; \
    rm -rf /tmp/node-compile-cache /tmp/nuclei* /root/.cache/nuclei /root/.config/ffuf /root/.config/httpx; \
    install -d -o 0 -g 10001 -m 0775 /opt/bbot-deps/cache/retire_cache

# Preinstall Playwright MCP and CLI so no network download is needed at runtime.
# @playwright/mcp: the seeded browser MCP runs the playwright-mcp binary directly.
# `npx @playwright/mcp` is not used: it queries the npm registry on every start.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# The three packages come from deploy/playwright/package-lock.json via `npm ci`, so
# every package in the tree - including the playwright-core copies @playwright/mcp
# and @playwright/cli load - has a version and an integrity hash in the repository.
# The versions are pinned twice (package.json and the ARGs below); the build fails if
# they disagree, and server/playwright_pins_test.go reads the ARGs. Upgrade
# deliberately. The pins bundle Chromium 159.0.8154.6 (Playwright revision 1255);
# server/playwright_pins_test.go asserts that the ARGs, the package-lock tree and
# the Chrome-for-Testing version recorded in deploy/playwright/browser-lock.env
# agree exactly.
ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
ARG PLAYWRIGHT_VERSION=1.65.1
COPY deploy/playwright/package.json deploy/playwright/package-lock.json \
     deploy/playwright/browser-lock.env deploy/playwright/install-verified-browsers.sh \
     /opt/playwright-tools/
# npm ci verifies every tarball against the lock's integrity hash. --ignore-scripts
# keeps npm lifecycle scripts out of the build; the browser downloads happen only in
# the explicit install lines below. The three names the image exposes on PATH are
# linked into /usr/local/bin, and both tools resolve their playwright-core from the
# locked tree instead of a global prefix.
#
# The Chromium, headless-shell and ffmpeg archives are not fetched by Playwright from
# the CDN: install-verified-browsers.sh downloads the exact URLs pinned in
# browser-lock.env with curl over HTTPS, checks the pinned size and SHA-256, and
# serves them from a loopback HTTP server through PLAYWRIGHT_DOWNLOAD_HOST. The same
# verified archives are used by the playwright install and by the playwright-core
# copy @playwright/mcp resolves. System dependencies come from the pinned apt list
# earlier in this stage, so no --with-deps run resolves them at build time.
RUN set -eux; \
    cd /opt/playwright-tools; \
    node -e 'const p=require("/opt/playwright-tools/package.json"); const want={"@playwright/cli":process.env.PLAYWRIGHT_CLI_VERSION,"@playwright/mcp":process.env.PLAYWRIGHT_MCP_VERSION,"playwright":process.env.PLAYWRIGHT_VERSION}; for (const name of Object.keys(want)) { if (p.dependencies[name]!==want[name]) { throw new Error("package.json pins "+name+"@"+p.dependencies[name]+", Dockerfile ARG is "+want[name]); } }'; \
    timeout -k 30 900 npm ci --ignore-scripts --no-audit --no-fund --fetch-retries=5 --fetch-retry-mintimeout=10000 --fetch-timeout=120000; \
    rm -rf /root/.npm/_logs /root/.npm/_cacache; \
    test "$(node -p 'require("/opt/playwright-tools/node_modules/@playwright/cli/package.json").version')" = "$PLAYWRIGHT_CLI_VERSION"; \
    test "$(node -p 'require("/opt/playwright-tools/node_modules/@playwright/mcp/package.json").version')" = "$PLAYWRIGHT_MCP_VERSION"; \
    test "$(node -p 'require("/opt/playwright-tools/node_modules/playwright/package.json").version')" = "$PLAYWRIGHT_VERSION"; \
    ln -sf /opt/playwright-tools/node_modules/.bin/playwright /usr/local/bin/playwright; \
    ln -sf /opt/playwright-tools/node_modules/.bin/playwright-cli /usr/local/bin/playwright-cli; \
    ln -sf /opt/playwright-tools/node_modules/.bin/playwright-mcp /usr/local/bin/playwright-mcp; \
    playwright-cli --help; \
    mcp_core="$(node -e 'const p=require("path"); const {createRequire}=require("module"); const r=createRequire("/opt/playwright-tools/node_modules/@playwright/mcp/cli.js"); process.stdout.write(p.dirname(r.resolve("playwright-core/package.json")))')"; \
    echo "playwright-core loaded by @playwright/mcp: $mcp_core"; \
    test -f "$mcp_core/cli.js"; \
    export MCP_PLAYWRIGHT_CORE="$mcp_core"; \
    timeout -k 60 1800 sh /opt/playwright-tools/install-verified-browsers.sh /opt/playwright-tools/browser-lock.env /tmp/playwright-archives \
      sh -c 'playwright install chromium && node "$MCP_PLAYWRIGHT_CORE/cli.js" install chromium'; \
    rm -f /tmp/playwright-archive-server.log; \
    rm -rf /tmp/node-compile-cache

# retire.js 5.3.0 for bbot's retirejs module (the module's default version). The
# module runs <deps>/tools/node/bin/node <deps>/tools/retirejs/node_modules/.bin/retire,
# so the npm tree is installed from a lock into /opt/retire and linked into bbot's
# fixed shared tools dir as well as /usr/local/bin. --ignore-scripts keeps npm
# lifecycle scripts out of the build; the lock's integrity hashes cover the full
# 35-package tree.
COPY deploy/retire/package.json deploy/retire/package-lock.json /opt/retire/
RUN set -eux; \
    cd /opt/retire; \
    timeout -k 30 900 npm ci --ignore-scripts --no-audit --no-fund --fetch-retries=5 --fetch-retry-mintimeout=10000 --fetch-timeout=120000; \
    rm -rf /root/.npm/_logs /root/.npm/_cacache; \
    test "$(node -p 'require("/opt/retire/node_modules/retire/package.json").version')" = "5.3.0"; \
    ln -sf /opt/retire/node_modules/.bin/retire /usr/local/bin/retire; \
    install -d -o 0 -g 10001 -m 0775 /opt/bbot-deps/tools/node/bin /opt/bbot-deps/cache/retire_cache; \
    ln -sfn /usr/local/bin/node /opt/bbot-deps/tools/node/bin/node; \
    ln -sfn /opt/retire /opt/bbot-deps/tools/retirejs; \
    test "$(retire --version)" = "5.3.0"; \
    rm -rf /tmp/node-compile-cache

# Build-time assertions for the bbot-recon tool set: every tool is on PATH so the
# bbot modules' bare-name exec resolves it, the downloaded binaries carry the target
# architecture, and the pinned versions plus medusa's SNMP module are live. masscan
# and medusa come from the pinned apt list; nuclei is the tools-stage binary (the
# same 3.11.1 the module pins), not a second install. This RUN also runs nuclei and
# retire, so it ends by deleting the per-run state they write, as the tools stage does.
RUN set -eux; \
    for tool in gowitness fingerprintx legba medusa masscan nuclei retire; do command -v "$tool" >/dev/null; done; \
    arch="$(dpkg --print-architecture)"; \
    for bin in /usr/local/bin/gowitness /usr/local/bin/fingerprintx /usr/local/bin/legba; do \
      machine="$(od -An -tx1 -j 18 -N 2 "$bin" | tr -d '[:space:]')"; \
      case "${arch}:${machine}" in \
        amd64:3e00|arm64:b700) ;; \
        *) echo "${bin} architecture mismatch: image is ${arch}, ELF machine is ${machine}" >&2; exit 1 ;; \
      esac; \
    done; \
    timeout 10 gowitness version | grep -q '3\.1\.1'; \
    timeout 10 fingerprintx --help >/dev/null; \
    timeout 10 legba --version | grep -q '1\.1\.1'; \
    timeout 10 medusa -d 2>&1 | grep -qi 'snmp'; \
    masscan --version 2>&1 | grep -q '1\.3\.2'; \
    nuclei -version 2>&1 | grep -q '3\.11\.1'; \
    test "$(retire --version)" = "5.3.0"; \
    test -x /opt/bbot-deps/tools/node/bin/node; \
    test -x /opt/bbot-deps/tools/retirejs/node_modules/.bin/retire; \
    test -d /opt/bbot-deps/tools/nuclei-state/templates/http; \
    grep -q 'BBOT_SHARED_DEPS_DIR' /usr/local/bin/bbot; \
    rm -rf /tmp/node-compile-cache /tmp/nuclei* /root/.cache/nuclei /root/.config/ffuf /root/.config/httpx

# Bake bbot's module data and config. Sources are commit-pinned raw URLs, checked
# by byte size and SHA-256 (deploy/bbot/data-lock.env); the config points the
# medusa/legba modules at the installed paths, and the patched retirejs module
# reads the installed jsrepository. The wrapper merges this config into the scan
# HOME on every invocation, so executor-run scans and upgraded deployments use the
# local data instead of the upstream URLs. The wrapper runs above are bbot
# invocations too, so the RUN ends by deleting bbot's module preload cache (a file
# directly in cache/, rebuilt on demand) and any node/nuclei/ffuf/httpx state they
# could have written.
COPY deploy/bbot/data-lock.env deploy/bbot/fetch-data.sh deploy/bbot/dry-run-overrides.yml /tmp/
COPY deploy/bbot/bbot.yml /tmp/bbot-modules.yml
RUN set -eux; \
    install -d -o 0 -g 10001 -m 0755 /opt/bbot-deps/data; \
    install -d -o 0 -g 0 -m 0755 /opt/bbot-config; \
    timeout -k 30 900 sh /tmp/fetch-data.sh /tmp/data-lock.env /opt/bbot-deps/data; \
    install -o 0 -g 0 -m 0644 /tmp/bbot-modules.yml /opt/bbot-config/bbot.yml; \
    rm -f /tmp/data-lock.env /tmp/fetch-data.sh /tmp/bbot-modules.yml; \
    test -s /opt/bbot-deps/data/seclists/snmp-communities.txt; \
    test -s /opt/bbot-deps/data/seclists/ssh-betterdefaultpasslist.txt; \
    test -s /opt/bbot-deps/data/seclists/ftp-betterdefaultpasslist.txt; \
    test -s /opt/bbot-deps/data/seclists/telnet-betterdefaultpasslist.txt; \
    test -s /opt/bbot-deps/data/seclists/vnc-betterdefaultpasslist.txt; \
    test -s /opt/bbot-deps/data/seclists/mssql-betterdefaultpasslist.txt; \
    test -s /opt/bbot-deps/data/seclists/mysql-betterdefaultpasslist.txt; \
    test -s /opt/bbot-deps/data/seclists/postgres-betterdefaultpasslist.txt; \
    test -s /opt/bbot-deps/data/retire/jsrepository-v4.json; \
    /opt/bbot/bin/python -c 'import yaml; yaml.safe_load(open("/opt/bbot-config/bbot.yml"))'; \
    /opt/bbot/bin/python -c 'import json; assert json.load(open("/opt/bbot-deps/data/retire/jsrepository-v4.json"))'; \
    retire_py="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.join(os.path.dirname(bbot.__file__), "modules", "retirejs.py"))')"; \
    grep -q '/opt/bbot-deps/data/retire/jsrepository-v4.json' "$retire_py"; \
    grep -q '/opt/bbot-deps/data/seclists/snmp-communities.txt' /opt/bbot-config/bbot.yml; \
    for name in ssh ftp telnet vnc mssql mysql postgresql; do grep -q "    ${name}_wordlist: /opt/bbot-deps/data/seclists/" /opt/bbot-config/bbot.yml; done; \
    head -n 1 /opt/bbot-config/bbot.yml | grep -qx '# artex-bbot-config-v2'; \
    test -r /opt/bbot-config/merge-bbot-config.py; \
    test -s /opt/bbot-config/bbot-cli-options.txt; \
    test "$(stat -c '%u:%g:%a' /opt/bbot-config)" = "0:0:755"; \
    test "$(stat -c '%u:%g:%a' /opt/bbot-config/bbot.yml)" = "0:0:644"; \
    test "$(stat -c '%u:%g:%a' /opt/bbot-config/bbot-cli-options.txt)" = "0:0:644"; \
    test "$(stat -c '%u:%g:%a' /opt/bbot-config/merge-bbot-config.py)" = "0:0:755"; \
    test ! -e /opt/bbot-deps/config; \
    /opt/bbot/bin/python -c 'import yaml; d = yaml.safe_load(open("/tmp/dry-run-overrides.yml")); assert d["dns"]["disable"] is True, d; assert d["speculate"] is False, d; assert d["dnsresolve"] is False, d'; \
    config_home=/tmp/bbot-config-check; \
    rm -rf "$config_home"; \
    mkdir -p "$config_home"; \
    HOME="$config_home" bbot --version >/dev/null; \
    head -n 1 "$config_home/.config/bbot/bbot.yml" | grep -qx '# artex-bbot-config-v2'; \
    grep -q 'snmp_wordlist: /opt/bbot-deps/data/seclists/snmp-communities.txt' "$config_home/.config/bbot/bbot.yml"; \
    /opt/bbot/bin/python -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])); assert d["deps"]["behavior"] == "disable", d' "$config_home/.config/bbot/bbot.yml"; \
    md5sum "$config_home/.config/bbot/bbot.yml" > /tmp/bbot-config-sum; \
    HOME="$config_home" bbot --version >/dev/null; \
    md5sum -c /tmp/bbot-config-sum; \
    rm -f /tmp/bbot-config-sum; \
    rm -rf "$config_home" /root/.bbot /root/.config/bbot /root/.cache/bbot; \
    rm -rf /opt/bbot-deps/cache/module_preload_cache; \
    rm -rf /tmp/node-compile-cache /tmp/nuclei* /root/.cache/nuclei /root/.config/ffuf /root/.config/httpx

# Strict dry-run of the bbot-recon modules. bbot can log an [ERRR] record and still
# exit 0, so a zero exit code is not the gate: check-bbot-dry-run.py fails on Setup
# soft-failed / Setup hard-failed / [ERRR] / [CRIT] records and on any requested
# module missing from the ### MODULES ENABLED ### table. The `if ! bbot ...` guard
# stays as a second, coarser check for a non-zero exit (a traceback or a CLI
# failure). HOME is a throwaway dir so bbot's ~/.bbot and the wrapper-merged config
# never touch /root.
# The throwaway config is the merged image config with
# deploy/bbot/dry-run-overrides.yml applied by the merger (--overrides, a structured
# deep merge rather than a YAML text append): DNS is disabled (a dry-run never
# resolves the target, and the offline RUN must not depend on a resolver), the
# default-enabled internal module speculate is turned off, and the resolver module
# dnsresolve is off too. speculate watches DNS_NAME, so bbot 3.1.0's preset.bake()
# would otherwise abort the dry-run with
# "[ERRR] dnsresolve is required by these enabled modules but is disabled: speculate."
# dnsresolve would not abort, but its setup() returns a soft failure while
# dns.disable is true ("DNS resolution is disabled in the config"), which
# check-bbot-dry-run.py rejects. Turning it off is only sound because nothing else
# needs it: portscan, the only -m module in this list that watches DNS_NAME, is
# absent as well (masscan itself is still asserted by the command -v checks
# above), so neither the -m list nor the enabled internal modules consume
# DNS_NAME. check-bbot-dns-disabled-modules.py re-derives both populations and the
# resolver switch from the installed bbot sources and the throwaway config, and
# fails before bbot runs if the config is not self-consistent.
#
# Each dry-run then drops its own cache but keeps the dependency installer's markers
# (the core-deps hash file and depsinstaller/setup_status.json): they are what makes
# the next scan skip install_core_deps() (apt/ansible), which the --network=none
# dry-run below cannot do. scripts/release/bbot-cache-preserve.sh asserts that both
# survive and documents how bbot names them. Each dry-run also clears the state a
# module setup can write outside $HOME (node's compile cache, nuclei's temp dirs
# and index cache, ffuf/httpx config).
RUN set -eux; \
    modules="$BBOT_DRY_RUN_MODULES"; \
    home=/tmp/bbot-dryrun-home; \
    rm -rf "$home"; \
    mkdir -p "$home/.config/bbot"; \
    /opt/bbot/bin/python /opt/bbot-config/merge-bbot-config.py /opt/bbot-config/bbot.yml "$home/.config/bbot/bbot.yml" --overrides /tmp/dry-run-overrides.yml; \
    /opt/bbot/bin/python /tmp/check-bbot-dns-disabled-modules.py "$modules" "$home/.config/bbot/bbot.yml"; \
    if ! HOME="$home" bbot --dry-run --no-deps -v -t example.com -m "$modules" --no-color >/tmp/bbot-dryrun.log 2>&1; then cat /tmp/bbot-dryrun.log; exit 1; fi; \
    /opt/bbot/bin/python /tmp/check-bbot-dry-run.py /tmp/bbot-dryrun.log "$modules" || { cat /tmp/bbot-dryrun.log; exit 1; }; \
    rm -f /tmp/bbot-dryrun.log; \
    rm -rf "$home" /root/.bbot /root/.config/bbot /root/.cache/bbot; \
    # Drop this run's cache but keep the dependency installer's markers (the
    # core-deps hash file and depsinstaller/setup_status.json): they are what makes
    # the next scan skip install_core_deps() (apt/ansible), which the --network=none
    # dry-run below cannot do. The helper asserts that both survive; see
    # scripts/release/bbot-cache-preserve.sh for how bbot names them.
    sh /tmp/bbot-cache-preserve.sh /opt/bbot-deps/cache; \
    rm -rf /opt/bbot-deps/temp/* \
           /opt/bbot-deps/tools/nuclei-templates.lock \
           /opt/bbot-deps/tools/sudo_askpass.py \
           /opt/bbot-deps/tools/nuclei-state/config /opt/bbot-deps/tools/nuclei-state/cache; \
    rm -rf /tmp/node-compile-cache /tmp/nuclei* /root/.cache/nuclei /root/.config/ffuf /root/.config/httpx; \
    install -d -o 0 -g 10001 -m 0775 /opt/bbot-deps/cache/retire_cache

# Same dry-run with no network at all. This is the proof that the medusa and
# retirejs setups and the nuclei template reuse need no downloads. The same
# checker gate applies (bbot's exit code alone is not enough, see above).
# legba is in the list, but its wordlists are read when a scan constructs a
# command (construct_command/handle_event), not in setup: the baked paths are
# asserted by the data RUN instead of by this dry-run.
RUN --network=none set -eux; \
    modules="$BBOT_DRY_RUN_MODULES"; \
    home=/tmp/bbot-offline-home; \
    rm -rf "$home"; \
    mkdir -p "$home/.config/bbot"; \
    /opt/bbot/bin/python /opt/bbot-config/merge-bbot-config.py /opt/bbot-config/bbot.yml "$home/.config/bbot/bbot.yml" --overrides /tmp/dry-run-overrides.yml; \
    /opt/bbot/bin/python /tmp/check-bbot-dns-disabled-modules.py "$modules" "$home/.config/bbot/bbot.yml"; \
    if ! HOME="$home" bbot --dry-run --no-deps -v -t example.com -m "$modules" --no-color >/tmp/bbot-offline.log 2>&1; then cat /tmp/bbot-offline.log; exit 1; fi; \
    /opt/bbot/bin/python /tmp/check-bbot-dry-run.py /tmp/bbot-offline.log "$modules" || { cat /tmp/bbot-offline.log; exit 1; }; \
    rm -f /tmp/bbot-offline.log /tmp/check-bbot-dry-run.py /tmp/check-bbot-dns-disabled-modules.py /tmp/dry-run-overrides.yml; \
    rm -rf "$home" /root/.bbot /root/.config/bbot /root/.cache/bbot; \
    sh /tmp/bbot-cache-preserve.sh /opt/bbot-deps/cache; \
    rm -rf /opt/bbot-deps/temp/* \
           /opt/bbot-deps/tools/nuclei-templates.lock \
           /opt/bbot-deps/tools/sudo_askpass.py \
           /opt/bbot-deps/tools/nuclei-state/config /opt/bbot-deps/tools/nuclei-state/cache; \
    install -d -o 0 -g 10001 -m 0775 /opt/bbot-deps/cache/retire_cache; \
    rm -f /tmp/bbot-cache-preserve.sh
# Agent processes run as the executor with HOME and XDG_CACHE_HOME in the data
# directory (server/execpriv_unix.go); the browsers installed above stay in root's
# cache, which /root's 0711 lets the executor reach.
ENV PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright
WORKDIR /app
# A passwd and group entry for the agent executor (the default -exec-uid and
# -exec-gid, 10001). Agent processes and stdio MCP servers run as that uid, and
# programs that look their own user up refuse to start without an entry: ssh
# exits with "No user exists for uid 10001". The home is the executor home the
# server prepares under the data directory. A custom -exec-uid needs its own entry.
RUN groupadd --gid 10001 artex-exec \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app/data/exec-home \
       --shell /usr/sbin/nologin artex-exec \
    && chage -d 1 artex-exec \
    && rm -f /etc/shadow- /etc/passwd- /etc/group- /etc/gshadow-
# Binary compiled from source in the build stage above.
COPY --from=build /out/artex /app/artex
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to artex — docker stop only signals PID 1; without forwarding, artex never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod 0711 /app \
    && chmod +x /app/artex /app/start.sh \
    && mkdir -p -m 0700 /app/keys \
    && chmod 0711 /root
# No setuid or setgid programs (su, passwd, mount, bbot's chrome_sandbox, ...): an
# agent process runs as the executor and must not regain root through one, even
# when the container runs without docker-compose.yml's no-new-privileges. This is
# also the last RUN, so it repeats the removals for the build-host state whose
# creators sit in earlier layers (machine id, node compile cache, nuclei/ffuf/httpx
# state): the shipped filesystem must not contain any of it.
RUN set -eux; \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} +; \
    rm -f /etc/machine-id /var/lib/dbus/machine-id; \
    rm -rf /tmp/node-compile-cache /tmp/nuclei* /root/.cache/nuclei /root/.config/ffuf /root/.config/httpx
COPY skills/ /app/skills/
# Third-party components shipped in this image (gowitness, legba, medusa, masscan,
# sqlmap, bbot, nuclei, Playwright/Chromium, ...) with their versions, licences and
# source URLs. Draft until owner/legal sign it off; it travels with the image.
COPY THIRD_PARTY_NOTICES.md /app/THIRD_PARTY_NOTICES.md
# Declared last: an ARG is part of the cache key of every RUN after it, and the
# revision changes on each commit, so declaring it earlier rebuilt the whole stage.
ARG ARTEX_VERSION=dev
ARG ARTEX_REVISION=
LABEL org.opencontainers.image.title="ARTEX" \
      org.opencontainers.image.version="${ARTEX_VERSION}" \
      org.opencontainers.image.revision="${ARTEX_REVISION}"
# persistence points: data/ (traffic index, task files, transcripts) and keys/ (jwt.key, secret.key, via ARTEX_JWT_KEY_DIR)
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
