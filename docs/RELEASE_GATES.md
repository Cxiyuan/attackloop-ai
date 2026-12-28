# 发布门禁清单

> 本清单是 [SECURITY_BASELINE.md](../SECURITY_BASELINE.md) 第 5 条的执行版本。
> 任一项失败或无法证明，发布即被阻断；不得以"先发布、后补证明"方式绕过。
>
> **状态约定（2026-12-27）**：发布流水线（[`.github/workflows/release.yml`](../.github/workflows/release.yml)）
> 与新增 CI 门禁已经写进仓库，但尚未在 GitHub Actions 上跑出绿色结果。凡是
> "自动验证"的条目仍保持未勾选；只有对应的 workflow 实际通过后，发布负责人才
> 可以勾选。勾选表示"证据已产生并审阅"，不表示"代码已经存在"。

## 0. 门禁与自动化映射

| 门禁 | 自动验证者 | 命令 / 位置 | 当前状态 |
| --- | --- | --- | --- |
| Go 模块完整性 | CI `go` job | `go mod verify`、`go mod tidy -diff` | 已接入，待绿通 |
| npm 锁定安装 | CI `web` / `verify` job | `npm ci --ignore-scripts`；`npm ci` | 已接入，待绿通 |
| npm 依赖漏洞门禁 | CI `web` job | `npm audit --audit-level=high`（只读查询 advisory 库） | 已接入，待绿通（当前 0 漏洞；moderate 的 dev-only 条目留给人工分诊） |
| Python `--require-hashes` | release `images` job（构建全部含 pip 的镜像；无哈希即构建失败） | `requirements-runtime.lock`、`requirements-bbot*.lock`、`Dockerfile.jepa` + `jepa_service/requirements.lock` | 部分接入：bbot module extras 仍动态解析，见第 7 节 |
| 容器基础镜像 digest | CI `go` job | `go test ./sandbox -run TestDockerfile...` | 已接入，待绿通 |
| 依赖/工具版本 pin | CI `go` job | Dockerfile pin tests（ffuf、adb、Frida、Playwright、TARGETARCH） | 已接入，待绿通 |
| `scripts/verify.sh --full` | CI `verify` job | `bash scripts/verify.sh --full` | 已接入，待绿通 |
| egress 回归 | CI `go` job | `bash egress-guard/test_entrypoint_shim.sh` | 已接入，待绿通 |
| 秘密扫描 | CI `secrets` job | `scripts/release/scan-secrets.sh` + `scripts/release/gitleaks.toml` | 已接入，待绿通 |
| release 脚本回归（bbot 配置合并 / 断网检查器 / wrapper） | CI `release-scripts` job | `actions/setup-python`（按 SHA 固定，Python 3.12）+ bbot venv 的锁定 PyYAML 6.0.3 + `test-merge-bbot-config.py`、`test-check-bbot-dns-disabled-modules.py`、`test-bbot-cli-options.py`、`test-bbot-wrapper.sh` | 已绿通的是合并器那一个（run 52154369802 / 52154373860）；后两个在 f3ba1ba 之后新增，待绿通 |
| 二进制双构建 | release `binaries` + `compare-binaries` | 5 个 target zip 逐文件 SHA-256 | 已接入，待绿通 |
| 镜像双构建 | release `images` + `compare-images` | OCI tar SHA-256 + manifest/config/layer digest | 已接入，待绿通 |
| SBOM | release `sbom` job | Syft 1.58.0，源码 + 6 个 OCI archive → CycloneDX JSON | 已接入，待绿通 |
| `SHA256SUMS` | release `attest` job | `scripts/release/write-checksums.sh` + `sha256sum -c` | 已接入，待绿通 |
| provenance / attestation | release `attest` job | `actions/attest-build-provenance`（文件级 subject） | 已接入，待绿通 |
| 发布说明 | release `release` job（仅 tag） | `scripts/release/render_release_notes.py` + `docs/release-notes-template.md` | 已接入，待绿通 |
| 第三方组件声明 | 人工 + 发布物检查 | [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) + CycloneDX SBOM | 草稿未签署，发布前需 owner/法务签字 |
| 上游差异审查 | 人工 | 对照上游基线 `ee55769` 审阅 diff | 未自动化 |

## 1. 发布前置条件

- [ ] 工作区干净，发布提交已签名或带有可验证的来源。
- [ ] 已比对固定上游 commit 与当前发布树，差异逐项审查完毕。
- [ ] 没有真实目标、凭据、Cookie、模型会话或未脱敏证据进入提交。
- [ ] `SECURITY_BASELINE.md` 的"尚未关闭的发布阻断项"全部关闭，或有操作者书面例外。

## 2. 依赖锁定与完整性

- [ ] Go：`go mod verify` 通过；`go.sum` 完整；构建不执行 `go get`。
      自动项：CI `go` job 的 `go mod verify` + `go mod tidy -diff`（`GOFLAGS=-mod=readonly`）。
- [ ] npm：存在 `web/package-lock.json`；构建只用 `npm ci`；不执行 `npm install` 或运行时 `npx` 拉取。
      自动项：CI 的 `npm ci --ignore-scripts`；release `binaries` job 显式 `npm ci` 后以
      `ARTEX_SKIP_NPM_CI=1` 调 `build.sh`。
      镜像内的 Playwright 组件（`@playwright/cli`、`@playwright/mcp`、`playwright`）用
      `deploy/playwright/package.json` + `package-lock.json` 走 `npm ci --ignore-scripts`，
      由 lock 的 integrity 与构建期版本断言（`node -p require(...).version` 逐个比对 Dockerfile ARG）
      验证，归入 release `images` job。
      `@playwright/mcp` 还带一层嵌套的预发布 pin：`playwright` 与 `playwright-core` 解析到
      `1.66.0-alpha-2026-11-18`（见 `deploy/playwright/package-lock.json` 的
      `node_modules/@playwright/mcp/node_modules/...` 条目），同样由 lock 的 integrity 固定，
      构建期不会另行解析。
      浏览器归档同样已锁定：`deploy/playwright/browser-lock.env` 固定 6 个归档的 URL、字节数与
      SHA-256（Chromium 159.0.8154.6 / revision 1255 与 FFmpeg，amd64 + arm64），
      `deploy/playwright/install-verified-browsers.sh` 先按锁下载并校验，再用 loopback
      `http.server` 把它们当作 `PLAYWRIGHT_DOWNLOAD_HOST` 供 `playwright install chromium`
      安装——构建期不再访问 Playwright CDN，`--with-deps` 也不再使用（apt 依赖来自快照）。
- [ ] Python：所有安装使用 `--require-hashes` 锁文件；没有无哈希的 `pip install`。
      现状：`Dockerfile.jepa` 用 `jepa_service/requirements.lock`；主 `Dockerfile` 的运行期
      pip 用仓库根目录的 `requirements-runtime.lock`（`pip install --require-hashes -r ...`，
      每行带 `--hash=sha256:`）；`Dockerfile.worker` 的 frida 与 bbot 安装分别用
      `requirements-frida.txt`、`requirements-bbot.lock`、`requirements-bbot-meteorjson.lock`，
      同样带哈希。校验者是镜像构建本身：缺哈希或哈希不符时 `pip install` 直接失败，
      因此归入 release `images` job（及 CI 中任何构建镜像的步骤）。
      bbot module extras 也已锁定：`requirements-bbot-modules.lock` 由
      `scripts/release/install-bbot-modules.sh` 安装，`scripts/release/install-bbot-base.sh`
      先把锁内的 setuptools/wheel 以 `--no-deps` 装好、其余用 `--no-build-isolation`，所以
      构建期不会有未哈希的构建后端下载；仓库内已没有任何构建步骤调用
      `bbot -y --install-all-deps`（只剩注释与文档里的历史说明）。非 pip 工具（gowitness、
      fingerprintx、legba）与媒体/字典数据另行锁定，见下。
      人工项：新增 Python 依赖必须重新生成锁文件，不许在 Dockerfile 里追加裸 `pip install`。
- [ ] bbot：只从固定版本、带哈希的锁文件安装；禁止构建期动态解析或在线升级。
      现状：bbot 自身的 base 安装用 `install-bbot-base.sh`（`requirements-bbot.lock` 与
      `requirements-bbot-meteorjson.lock`，`--require-hashes`；无 wheel 的 sdist 用锁内
      setuptools/wheel + `--no-build-isolation` 构建）；module extras 用
      `requirements-bbot-modules.lock`；非 pip 工具（gowitness 3.1.1、fingerprintx 1.1.4、
      legba 1.1.1）按 URL + 字节数 + SHA-256 安装；medusa/masscan 走 apt 精确版本；
      retire.js 5.3.0 走 npm lock；模块字典与 retirejs 库用 `deploy/bbot/data-lock.env`
      （SecLists 9d4bac7、RetireJS 59fe6ea）固定 commit + SHA-256 后烘焙进镜像。
      `bbot -y --install-all-deps` 已从所有构建步骤移除。release workflow 的二进制构建
      不安装 bbot。
- [ ] 容器基础镜像全部按 `@sha256:` digest 固定。
      自动项：`go test ./sandbox -run 'TestDockerfileBaseImagesArePinnedByDigest|...'`。
- [ ] 新增/升级依赖附来源、commit、diff、维护者与审计结论。人工项。
- [ ] 构建在断网环境或白名单内部镜像中成功完成；联网步骤逐项记录原因。
      **未关闭**：release workflow 需要 GitHub/registry/包仓库网络；本文件记录联网步骤，
      但没有网络级强制。

## 3. 安全行为验证

- [ ] `bash scripts/verify.sh --full` 通过（需要 Go、Node、shellcheck 等工具）。
      自动项：CI `verify` job；shellcheck 由 `scripts/release/install-shellcheck.sh` 固定安装。
- [ ] `bash egress-guard/test_entrypoint_shim.sh` 通过，验证 `EGRESS_MODE` 未设置即失败、空 scope 不回退 `monitor`。
      自动项：CI `go` job。
- [ ] 认证异常 fail-closed；空 `ARTEX_RUNNER_TOKEN` 无法启动 runner。
      由 Go 测试覆盖，但仍需在发布候选上人工确认部署配置。
- [ ] 面板默认绑定 loopback；Docker socket 只暴露给 runner 所需的最小范围。
      人工/部署审查项；compose 与文档审查。
- [ ] 更新检查、OTEL、上下文统计、流量录制均为显式开启；内容采集默认 `NO_CONTENT`。
      现状：更新检查需 `ARTEX_UPDATE_CHECK=1` + URL；OTEL 需 OTLP endpoint；上下文统计需
      `ARTEX_CONTEXT_TELEMETRY=1`；`traffic_capture` 与 `agent_traffic_binding` 默认 `false`
      （`server/manager.go` 的 `defaultTrafficCapture` / `defaultAgentTrafficBinding`，缺失或
      读失败一律按 `false`，见 `TestPutSettingsStoreFailureChangesNothing` 与
      `TestBoolSettingDefaultsAndReadErrors`）。人工复核项：发布候选上确认没有把默认值改回 `true`。
- [ ] 构建路径中存在 `NEXT_TELEMETRY_DISABLED=1`。
      release 与 CI 的 workflow 级 env 均设置；Dockerfile 构建阶段也设置。
- [ ] 全仓库审查没有 `curl | sh`、硬编码凭据、隐藏 API 或绕过审批的路径。
      秘密扫描只覆盖凭据；`curl | sh`/隐藏 API 仍需人工审查。
- [ ] 秘密扫描（gitleaks、trufflehog 或同等工具）无未批准命中。
      自动项：CI `secrets` job，gitleaks 8.30.1（版本与 SHA-256 见第 6 节）。
      `scripts/release/gitleaks.toml` 只放行已审阅的测试夹具与 3 处已审阅例外（2 个误报 + 1 个已从 ci.yml 移除的测试密钥）；
      新命中必须逐条审阅。

## 4. 发布物与证明

- [ ] 生成 SBOM（CycloneDX 或同等格式），覆盖 Go、npm、Python 与容器基础镜像，并随发布物归档。
      自动项：release `sbom` job 生成 `source.cyclonedx.json` 与 6 个镜像 SBOM；
      它们会进入 `SHA256SUMS`、attestation 与 release bundle。尚未实际运行。
- [ ] 生成 `SHA256SUMS`，并在发布后重新校验通过。
      自动项：release `attest` job 生成并立即 `sha256sum -c`；`release` job 在发布前再次校验。
- [ ] 生成构建 provenance 或对发布物签名（Sigstore/cosign、minisign 等），提供验证命令。
      自动项：`actions/attest-build-provenance` v4.2.2 对 zip、OCI tar、SBOM 与
      `SHA256SUMS` 做文件级 attestation；验证命令见第 6 节。不推 registry。
- [ ] 两套干净环境使用相同输入各构建一次，产物哈希一致；差异已记录原因并经操作者批准。
      自动项：release `binaries`（两个独立 job）与 `images`（matrix `build: 1/2`）；
      限制见第 6.4 节。尚未实际运行。
- [ ] 发布物包含 `THIRD_PARTY_NOTICES.md`，列全镜像内的第三方组件、版本、许可证与源码地址；
      GPL/AGPL 组件（gowitness、legba、medusa、masscan、sqlmap、bbot）提供对应源码获取方式。
      现状：文件已入库（草稿，**未签署**）；打包已接线——主/worker/mcp-rea/jepa 四个镜像
      `COPY` 到 `/app/THIRD_PARTY_NOTICES.md`，`build.sh` 的 `package_binary` 复制进每个
      release zip（缺文件直接 `die`）；runner 与 egress-proxy 不额外引入第三方组件，只有发行版
      基础镜像，未放置副本。
- [ ] 发布说明写明版本、上游基线 commit、差异摘要、依赖变更与已知风险。
      自动项：tag 事件的 `release` job 用 `render_release_notes.py` 渲染；
      模板为 `docs/release-notes-template.md`。上游基线固定为 `ee55769`。

## 5. 发布决策

- [ ] 以上全部通过。
- [ ] 发布负责人明确确认"无未关闭的安全阻断项"。
- [ ] 任何例外都有操作者书面批准、范围与到期时间。

## 6. 发布流水线与验证命令

### 6.1 触发方式

| 事件 | dry-run | 说明 |
| --- | --- | --- |
| push `v*` tag | 否 | 构建、校验、生成 SBOM/attestation，并创建 GitHub Release |
| push `release-gates` 分支 | 是 | 完整构建与校验，不创建 Release、不打 tag、不推镜像 |
| `workflow_dispatch` | 默认是 | 输入 `dry_run`（boolean，默认 `true`）；只有 `dry_run=false` 且 ref 是 `v*` tag 才发布 |

流水线本身**不创建 tag、不推容器镜像到任何 registry**。唯一的发布写操作是 tag 事件的
`gh release create`。所有 action 按 40 字符 commit SHA 固定。dry-run 仍会生成该次运行的
provenance attestation 记录（用于在真实 tag 之前验证 `id-token`/`attestations` 权限），
但不会创建 Release、tag 或镜像。

### 6.2 Job 图

```
prepare ─┬─> binaries (build 1, build 2) ──> compare-binaries ─────────────┐
         └─> images (6 Dockerfile × build 1/2) ─┬─> compare-images ────────┤
                                                └─> sbom (源码 + 6 份 SBOM) ─┤
                                                                             └─> attest ─> release (仅 v* tag 且非 dry-run)
```

- `binaries`：checkout → setup-go（`go-version-file`）→ setup-node 22.24.0 → `npm ci --ignore-scripts` →
  `ARTEX_BUILD_VERSION=<version> ARTEX_REVISION=<sha> ARTEX_COMPRESS=0 ARTEX_PACKAGE=1 bash ./build.sh --release`。
- `compare-binaries`：下载两个 artifact，逐文件比较 SHA-256；zip 与 `SHA256SUMS` 都在比较范围内。
- `images`：`docker/setup-buildx-action`（docker-container driver，BuildKit 镜像按 digest 固定）+
  `docker buildx build --no-cache --provenance=false --sbom=false --output type=oci,dest=...,tar=false,rewrite-timestamp=true`
  （`SOURCE_DATE_EPOCH` 取 git commit 时间；`tar=false` 输出 layout 目录，再由脚本做确定性打包）。
  **OCI tar 不离开镜像 job**：build 1 上传 `<image>.fingerprint.json`（tar SHA-256 与全部
  index/manifest/config/layer/blob digest）加该镜像的 CycloneDX SBOM；build 2 只上传自己的
  fingerprint。Syft 只在 build 1 的 leg 里跑（6 次而不是 12 次）。
- `compare-images`：比较两份 fingerprint（tar SHA-256 与逐层 digest），不一致时报告具体
  镜像、层与 blob digest。首次 dry-run 的上传方案是 6 个 OCI tar（main 约 1.9 GiB、六个合计
  约 2.8 GiB），撞上 GitHub artifact 存储上限，因此改为只传指纹与 SBOM。
- `sbom`：固定 Syft 只扫源码树，再下载 6 份镜像 SBOM 与 6 份 fingerprint 做数量与存在性校验
  （发现任何 `.oci.tar` 直接失败），共 7 份 CycloneDX JSON。
- `attest`：汇总平铺 release 目录 → 生成并复核 `SHA256SUMS` → 文件级 provenance attestation →
  上传 release bundle。
- `release`：仅 `v*` tag 且 `dry_run=false`；下载 bundle、再次校验 `sha256sum -c`、渲染说明、
  `gh release create --verify-tag` 上传全部产物。

### 6.3 Action 与第三方工具 pin

Action（40 字符 commit SHA）：

| Action | 版本 | Commit SHA | 来源 |
| --- | --- | --- | --- |
| `actions/checkout` | v4.2.2 | `11bd71901bbe5b1630ceea73d27597364c9af683` | github.com/actions/checkout |
| `actions/setup-go` | v5.1.0 | `41dfa10bad2bb2ae585af6ee5bb4d7d973ad74ed` | github.com/actions/setup-go |
| `actions/setup-node` | v4.1.0 | `39370e3970a6d050c480ffad4ff0ed4d3fdee5af` | github.com/actions/setup-node（Node 固定 22.24.0，setup-node 校验 nodejs.org SHASUMS256） |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | github.com/actions/upload-artifact |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | github.com/actions/download-artifact |
| `docker/setup-buildx-action` | v4.4.1 | `f87e5991a6d7451dcb8d9637bfbc97413f497069` | github.com/docker/setup-buildx-action（buildx 固定 v0.39.1） |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` | github.com/actions/attest-build-provenance |

Go 工具链由 `go.mod` 的 `go 1.26.11` 固定（`go-version-file`）；镜像内的 Go 构建阶段使用
`golang:1.26.12-bookworm@sha256:...`（Dockerfile 已按 digest 固定，由 Dockerfile pin test 检查）。

第三方二进制（`scripts/release/install-*.sh` 内固定版本、SHA-256，下载后先校验再解压）：

| 工具 | 版本 | 资产 | SHA-256 | 审计结论 |
| --- | --- | --- | --- | --- |
| Syft | v1.58.0 | `syft_1.58.0_linux_amd64.tar.gz` | `8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8` | 官方 anchore/syft release；与 release 的 `checksums.txt` 及 GitHub asset digest 一致；离线扫描，关闭应用更新检查 |
| gitleaks | v8.30.1 | `gitleaks_8.30.1_linux_x64.tar.gz` | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` | 官方 gitleaks release；与 release 的 `checksums.txt` 及 GitHub asset digest 一致；离线扫描 |
| ShellCheck | v0.12.0 | `shellcheck-v0.12.0.linux.x86_64.tar.xz` | `28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754` | 官方 koalaman/shellcheck release；上游未发布 checksums 文件，SHA-256 为 GitHub asset digest 并经下载复算；静态二进制 |

构建器镜像：`moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c`
（Docker Hub 官方 `moby/buildkit`，按 digest 固定，两个 matrix leg 使用同一个 builder）。

`install-*.sh` 只使用 `curl -o` 下载文件、`sha256sum -c` 校验、`tar` 解压；没有
`curl | sh`，也不执行上游安装脚本。

### 6.4 可复现构建措施与限制

已做：

- 二进制：`-trimpath`、`-buildid=`、`CGO_ENABLED=0`、固定 `ARTEX_BUILD_VERSION` 与
  `ARTEX_REVISION`；`build.sh` 打包前把包内所有文件 mtime 固定为 1980-01-01 00:00 UTC
  （`TZ=UTC`），按 C locale 排序文件列表并用 `zip -X -9 -@`；不使用 UPX。
- Next.js：`web/next.config.mjs` 的 `generateBuildId` 不再使用随机值；有
  `ARTEX_BUILD_VERSION` 时由版本 + revision 派生，否则使用稳定值。
- 容器：BuildKit `rewrite-timestamp=true` + commit 时间 `SOURCE_DATE_EPOCH`；OCI layout
  由 `scripts/release/pack_oci.py` 重新打包（排序、固定 mtime/uid/gid/权限、ustar）；
  Builder 镜像按 digest 固定；每个 matrix leg 使用全新 builder + `--no-cache`。
- 双构建比较：二进制逐文件 SHA-256；镜像比较 OCI tar SHA-256，并在失败时列出具体
  blob/layer digest。

限制（未关闭）：

- 容器镜像只构建 `linux/amd64`。多架构会扩大 matrix，并且 apt 运行期阶段需要 QEMU，另立变更。
- 五个 Dockerfile 的 apt 源全部指向同一个 `snapshot.debian.org` 时间戳
  （`20261227T000000Z`，见各 Dockerfile 的 `sources.list` 段落；仓库内没有 yum/dnf 阶段），
  因此 apt 拉取的是同一批字节。仍是外部依赖：快照服务下线、变更或丢弃该时间戳时，
  两次构建会不一致并使 `compare-repro` 失败（不会静默通过），此时必须同时改五个文件的时间戳。
  每个直接安装的 apt 包都写了 `pkg=version`（五个 Dockerfile 合计 102 个 token；jepa 镜像
  不装 apt 包），版本取自该快照时刻，缺失或版本不存在时构建直接失败，不做降级。
- 主镜像内的 npm/Next 构建与二进制包的 Next 构建使用不同的 build ID 来源（镜像阶段拿不到
  `ARTEX_BUILD_VERSION`），只影响镜像与二进制之间的字节一致性，不影响各自的双构建比较。
- 镜像证明以 fingerprint + SBOM 形式上传，OCI tar 既不是 artifact 也不是 release asset，
  因此比较与校验依赖 job 自己算出的指纹（compare 阶段无法用上传的字节重新算 build 1 的 tar
  哈希），失败诊断依赖指纹中的 blob/layer digest。
- 发布物体积：单次上传约 250–300 MiB、最大单件约 121 MiB；GitHub Release 单文件上限 2 GiB
  已不再构成风险（仍会在 `gh release create` 失败时显式报错，不会静默跳过）。
- `verify.sh --full` 与镜像矩阵均为重任务；PR 只跑 `verify`/`go`/`web`/`secrets`，镜像只在
  release workflow（含 `release-gates` push）跑。

### 6.5 验证命令

```bash
# 发布物完整性（release bundle 目录内）
sha256sum -c SHA256SUMS

# 文件级 provenance（对每个 zip / fingerprint / SBOM / SHA256SUMS 各执行一次）
gh attestation verify <artifact> --repo Cxiyuan/attackloop-ai

# 列出本仓库的 attestation
gh attestation list --repo Cxiyuan/attackloop-ai

# 手动复跑秘密扫描（需要 gitleaks 在 PATH，CI 用固定版本安装）
bash scripts/release/scan-secrets.sh
```

## 7. 当前已知阻断项

实现已入库，**待 B/C follow-up 合并与 dry-run 绿通后确认**（现在不作为"已关闭"计数）：

- 运行期 pip 基础安装改为 `requirements-runtime.lock` + `--require-hashes`；bbot module
  extras 用 `requirements-bbot-modules.lock`，base 安装用锁内 setuptools/wheel +
  `--no-build-isolation`。
- 镜像内 Playwright npm 组件改为 `deploy/playwright/package.json` + `package-lock.json` +
  `npm ci --ignore-scripts`，并由构建期版本断言逐包校验；浏览器归档用
  `deploy/playwright/browser-lock.env`（6 个归档 URL + 字节数 + SHA-256）经 loopback
  本地服务安装，构建期不再访问 CDN。
- apt 源固定到 `snapshot.debian.org/20261227T000000Z`，且每个直接安装的包都带
  `pkg=version`（五个 Dockerfile 共 102 个 token）。
- `traffic_capture` 与 `agent_traffic_binding` 默认值改为 `false`，必须由操作员显式开启。

以下项目仍未关闭，发布前必须处理：

1. **镜像双构建不一致**：首次 dry-run 记录的两份 fingerprint 在 6 个镜像上全部不一致
   （内容差异，不只是元数据；main 7 层、worker 3 层、runner/egress-proxy 各 1 层、jepa 1 层、
   mcp-rea 3 层）。清理工作（apt/dpkg 日志、pip `--no-compile`/pycache、npm 日志、useradd
   shadow 日期等）在 follow-up 中进行；**不得为了变绿而放宽 compare 的比较范围**。
2. **未签名提交**：第 1 节要求发布提交已签名或带可验证来源，当前提交未签名；签名在打 tag 时
   再做。
3. 新发布流水线尚未在 GitHub Actions 上跑通（dry-run 尚未产出一份绿色结果）。最新证据
   （run 52166926026，HEAD ba55ec7）：`binaries 1/2`、`binaries 2/2`、`compare-binaries` 均
   success；**12 个镜像里 main build 1 已 success**（speculate/dnsresolve 修复生效），其余 11
   个 success，main build 2 仍在跑；artifact 上传未撞配额。更早的证据（run 52154369786，
   public 仓库）：`binaries 1/2` 与 `binaries 2/2` 均 success，
   `compare-binaries` success —— **二进制双构建可复现已证明**；除 main 外 10 个 sidecar
   镜像的 build 1/2 全部 success（apt 精确版本、bbot module lock、Playwright 本地归档、离线
   数据烘焙、可复现清理都在构建层面通过）；artifact 上传未再撞配额。**main 镜像未通过**：
   bbot dry-run 报 `dnsresolve is required by these enabled modules but is disabled:
   speculate`（run 52154369786 与 52156244540 两次）。除镜像双构建、
   Syft 扫描、attestation 权限与磁盘之外，当前还有一条账号级阻断：
   GitHub Actions artifact 存储配额已耗尽，连 KB 级 fingerprint 上传都被拒。C 的 follow-up
   已把 OCI tar 从 artifact 与 release 中移除（镜像 job 内跑 Syft，只传 fingerprint JSON +
   SBOM JSON，上传集约 250–300 MiB）；配额释放/提升由操作者处理。
4. 新 CI 门禁尚未全绿：`secret scan`、`web`、`release-scripts`、`go` 已绿（run 52166925989 /
   52166932300 在 HEAD ba55ec7 上只有 verify 红）；`verify.sh --full` 唯一失败是
   `scripts/release/test-bbot-wrapper.sh:237` 的 shellcheck SC1007（`HOME=` 空赋值写法，
   与仓库既有 `HOME=''` 惯例不符）。biome formatter 那处（main-content.tsx）已修并确认绿。
   `verify.sh` 的 biome 步骤用 `biome ci . --diagnostic-level=error`，只有 error 级诊断致命
   （biome 2.5.1 不支持 `--no-errors-on-warnings`）。
5. **第三方组件声明未签署**：`THIRD_PARTY_NOTICES.md` 为草稿，GPL/AGPL 组件
   （gowitness/legba GPL-3.0、medusa/sqlmap GPL-2.0、bbot AGPL-3.0、masscan AGPL-3.0 待确认）
   的"聚合 / 衍生"定性待法务。分发接线已入库（四个镜像 + 每个 release zip），但**未经镜像
   构建与打包验证**，且签字前不得对外声称合规已确认。
6. **`portscan` 在默认 executor 下不可用**：masscan 需要 root/`CAP_NET_RAW`，agent 以
    uid 10001 + `no-new-privileges` 运行。masscan 保留在镜像中供将来经批准的特权路径使用，
    当前不提供提权包装，安全边界不变；`skills/bbot-recon/SKILL.md` 已按此标注。
7. 镜像发布物仅 `linux/amd64`；多架构发布需要单独变更。
8. 上游差异审查仍是人工门禁，未由流水线证明。
9. **B1 未关闭，QA5/B2 修复已入库待证明**：`dns.disable`/`speculate: false`/
   `dnsresolve: false`、overrides 结构化 merge 已入库，run 52166926026 中 **main build 1 已
   success**（`[ERRR] ... speculate` 与 `Setup soft-failed for dnsresolve` 都不再出现）。
   73c8f05 与 19e933e 又改掉后续 QA 指出的问题：wrapper 不再做字符串匹配，改为从已安装
   bbot 源码（`args.py`，只读）生成**精确选项表**（`scripts/release/bbot-cli-options.py`，
   REQUIRED 覆盖 `--no-color`/`-om`/`-n`，测试表由生成器产出），`--in`/`--confi`/`-vc` 等缩写
   与组合短选项一律 exit 2；config 值以 `-` 开头、带前后空白、含换行/控制字符、为空、`--`、
   `deps.*` 全部拒绝；`BBOT_SHARED_DEPS_DIR` 固定为 `/opt/bbot-deps`；`BBOT_TESTING`/
   `BBOT_TEST_CONFIG_DIR` 被 unset；HOME 空/unset fail-closed；image-owned 输入移到
   `/opt/bbot-config`（目录 root:root 0755，`merge-bbot-config.py` 与 wrapper 0755，
   生成的 `bbot-cli-options.txt` 0644——executor 只能读，不能替换）；checker 按 bbot loader
   语义只认 internal 顶层文件。
   上面三件事（选项表含 bbot 3.1.0 的 `--no-color`、trailing args 不被吞、dnsresolve 的
   soft-fail 不再出现）已由 release dry-run 52204856803 与 52213371755 的 main build 1/2
   success 证明：两次构建都跑完两条 strict dry-run，`check-bbot-dry-run.py` 与
   `check-bbot-dns-disabled-modules.py` 都没有报错，其中一条 RUN 就是 `--network=none`。
   更早的 52166926026 曾卡在 web stage 的 `npm ci` 约 75 分钟（被手动取消），9df2b40 的
   fetch 超时/重试已解决该问题。
10. **M2 已合并但有重大问题**：`release-scripts` job 已绿（run 52154369802/52154373860），
   但 QA 指出 M2-1（image-owned 模块的**子键**语义：当前只按整块 `modules.<name>` 比较，
   子键级语义不清）、M2-2（merge 失败仅 warning，可能静默回退到运行时联网取数据）、M2-3
   （wrapper 不强制 `--no-deps`）三项为 major，Worker B 正在修；`deploy/bbot/data-lock.env`
   注释里的 "copies ... on first use" 与实际"每次调用 merge"不一致，同属 M2-1 范围。

本次变更没有创建 tag、没有创建 GitHub Release、没有推送任何容器镜像。
