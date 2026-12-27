# 安全硬约束（项目基线）

> 生效日期：2026-12-25。适用范围：本仓库的全部代码、构建、发布与运维。
>
> **本文件是发布阻断条件，不是建议。** 违反任一条的变更不得合并、不得发布。唯一合法的例外是操作者在 issue、PR 或安全事件单中给出的书面批准，并写明范围与到期时间。

## 0. 当前落实状态

已落实：

- 已移除上游 GitHub 仓库元数据、远程与历史；代码基线为自有提交，当前 remote 只有操作者
  自有仓库 `Cxiyuan/attackloop-ai`，不指向上游。
- 更新检查默认关闭，且必须显式设置 `ARTEX_UPDATE_CHECK_URL`；不再访问硬编码的 GitHub API。
- OpenTelemetry 默认关闭（只有配置 OTLP endpoint 才导出）；GenAI 内容采集默认 `NO_CONTENT`。
- Next.js 构建设置 `NEXT_TELEMETRY_DISABLED=1`（Dockerfile 与本地 build/install/update 脚本）。
- 上下文统计默认关闭，必须显式 `ARTEX_CONTEXT_TELEMETRY=1`（或 `true/on/yes`）。
- `egress-guard` 必须显式设置 `EGRESS_MODE`；未设置即启动失败，空 scope 不再回退 `monitor`。
- `install.sh` 不再执行 `curl | sh`；Docker 只能从发行版仓库安装或由操作者手动安装。
- runner token 为空时拒绝启动；面板默认绑定 `127.0.0.1`；容器基础镜像按 digest 固定。
- 运行期 Python 依赖（`requirements-runtime.lock`、`requirements-bbot*.lock`、
  `requirements-bbot-modules.lock`）与 `Dockerfile.jepa` 的 `jepa_service/requirements.lock`
  均以 `--require-hashes` 安装；bbot 的 sdist 用锁内 setuptools/wheel +
  `--no-build-isolation` 构建，不再有未哈希下载，构建步骤也不再调用
  `bbot -y --install-all-deps`。
- 运行期 Python 版本已升级到不含已知 CVE 的组合：`requests` 2.34.2、`urllib3` 2.8.1、
  `jinja2` 3.1.6、`lxml` 6.2.1（以 `requirements-runtime.lock` 为准）。
- 镜像内的 Playwright 组件（`@playwright/cli`、`@playwright/mcp`、`playwright`）由
  `deploy/playwright/package.json` + `package-lock.json` 经 `npm ci --ignore-scripts` 安装，
  并在构建期逐包断言版本。浏览器归档由 `deploy/playwright/browser-lock.env` 固定
  （6 个归档的 URL + 字节数 + SHA-256），经 loopback 本地服务安装，构建期不访问 CDN。
- 五个 Dockerfile 的 apt 源固定到 `snapshot.debian.org/20261227T000000Z`；仓库内无 yum/dnf。
- 发布流水线已重建为 `.github/workflows/release.yml`（SBOM、SHA256SUMS、文件级 provenance、
  二进制与镜像双构建比对、dry-run 门禁）与 `.github/workflows/ci.yml`（`go` / `web` /
  `verify` / `secrets`，全部 action 按 commit SHA 固定，`permissions: contents: read`）。
  实现已入库，**尚未跑出绿色结果**，因此门禁勾选状态见 [docs/RELEASE_GATES.md](docs/RELEASE_GATES.md)。
  凡是"实现已入库"的条目在 dry-run 全绿与 follow-up 合并前都不算已关闭。
- `traffic_capture` 与 `agent_traffic_binding` **默认关闭**：缺失、非法或不可读的值一律按
  `false` 处理（`boolSettingOrFailClosed`），必须由操作员在系统设置显式开启。开启前的产品
  行为是“不录制、不自动绑定”，符合第 4 节“本地流量录制必须明确告知并由操作员开启”。
- 红队利用能力（WAF 绕过 / GetShell）由单一设置 `redteam_exploitation_enabled`
  控制，**默认关闭**，没有环境变量后门；读取失败一律 fail-closed 为 `false`。
  关闭时相关工具与提示词完全不存在，运行中关闭立即撤销（见第 0.1 节）。

尚未关闭的发布阻断项（截至本提交）：

- 新发布流水线与新增 CI 门禁尚未在 GitHub Actions 上跑出绿色结果。首次 `release-gates`
  push 的 dry-run 是唯一证据来源；在它全绿并被审阅之前不得 tag、不得创建 GitHub Release、
  不得推送镜像（`docs/RELEASE_GATES.md` 的自动项保持未勾选）。
- 第三方组件声明未签署：镜像内含 GPL/AGPL 组件（gowitness、legba、medusa、masscan、sqlmap、
  bbot），[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 为草稿，源码获取方式与"聚合/衍生"
  定性待 owner 与法务书面确认；签字前不得对外声称第三方合规已确认，该文件也尚未随镜像与
  zip 分发。
- `portscan` 模块在默认 executor（uid 10001 + `no-new-privileges`）下不可用：masscan 需要
  root/`CAP_NET_RAW`。masscan 保留在镜像供将来经批准的特权路径使用，不提供提权包装，
  安全边界不变。
- 上游差异审查仍是人工门禁（对照上游基线 `ee55769`），未由流水线证明。
- 镜像发布物仅 `linux/amd64`；多架构发布需另立变更（apt 运行期阶段需要 QEMU）。
- apt 包版本逐个写死为 `pkg=version`（五个 Dockerfile 共 102 个 token），版本由
  `snapshot.debian.org/20261227T000000Z` 决定；快照服务变更仍会让双构建比对失败。
- 镜像双构建尚未证明可复现：首次 dry-run 中 6 个镜像的两份 fingerprint 全部不一致，
  清理工作在 follow-up 中进行，不得为变绿而收窄比较范围。
- B1（bbot 断网 dry-run、`dns.disable`）的实现已入库，run 52166926026 中 main build 1 已
  success（speculate 与 dnsresolve 两条错误均消失）；但 QA 对 ba55ec7 静态复审 FAIL：wrapper
  未拒绝 `--in`（`--install-all-deps` 的唯一前缀）仍可绕过 `--no-deps`（blocker），另有
  config 缩写、`BBOT_SHARED_DEPS_DIR` 未固定等 major，修复未完成。
- M2（executor 侧 wrapper 配置合并）的实现已入库且 `release-scripts` job 已绿（run
  52154369802/52154373860），但 QA 判定 M2-1 子键语义、M2-2 merge 失败仅 warning、M2-3
  wrapper 不强制 `--no-deps` 为 major，修复未完成。
- 镜像双构建：二进制已证明可复现（compare-binaries success），10 个 sidecar 镜像双构建通过，
  但 main 镜像尚未构建成功（卡在 B1），因此镜像层面的可复现性仍未证明。
- 发布提交未签名（第 1 节要求已签名或带可验证来源），签名在打 tag 时再做。
- Go 模块路径仍为 `github.com/Autumn-27/artex`，并 `replace` 到 `github.com/BaaRai/Norma`。这是构建需要的上游依赖，不是仓库远程；升级或替换前必须按第 1 条审计。

## 0.1 红队利用能力（WAF 绕过 / GetShell）

该能力会向目标发送可能改变状态、并可能建立会话的请求，因此按最严格的口径约束：

- **默认关闭、显式开启、运行时可撤销**：设置键 `redteam_exploitation_enabled`，
  缺省/非法/不可读一律为 `false`。不提供任何环境变量或隐藏开关来启用它。
- **工具级 fail-closed**：开关、任务证据记录器、任务 scope、出站策略、状态变更
  租约、证据写入任一缺失，工具报错并且**不发送任何请求**。
- **证据记录与 `traffic_capture` 解耦**：红队动作的请求/响应作为**当前任务的
  证据**记录到本地流量存储，无需也不得通过打开全局流量录制来实现。`traffic_capture`
  的默认值条目不因本能力改动，仍是待操作者单独决策的阻断项。
- **语义门槛**：响应差异只是 candidate；只有语义 oracle 明确 `confirmed` 才允许
  标记成功。禁止把"响应不同""上传成功""反射参数"当作执行证据。
- **反伪造**：`waf_profile` 与 `foothold` 是工具专属事实 subtype，`record_fact`
  拒绝写入；开关开启时 getshell/RCE 类目标的 `prove_goal` 要求存在 active、
  verified、未过期、scope 内的会话与对应 `execute_command` capability。
- **命令策略**：破坏性、持久化、提权、批量收集与外联命令在发送前拒绝，不提供
  绕过参数；需要时走 `ask_operator` 人工审批。注入 template 的固定部分与每次
  渲染出的完整命令都过同一策略，空 template 不能夹带命令。
- **凭据不出源**：会话凭据只发往 seed 交换的 scheme+host+port；webshell 的
  `upload.url` / `shell_url` 跨源即拒绝，0 请求。
- **请求预算硬上限**：预算在发送器内、每个请求发出前检查，任何 oracle 无法超发。
- **清理不留白**：任务 pause/stop/delete 与关闭开关都会结算 active 会话，能删的
  真删，删不掉的记 `cleanup_failed` 并写操作员可见残留提示；不允许 `cleanup=false`
  把上传的 shell 留在目标上。
- **不新增网络面**：不新增面板 HTTP 路由、不监听新端口、不引入外部指纹或回调服务。
- **不做**：reverse/bind shell、隧道与代理、横向移动、持久化、凭据导出、
  JSP/ASPX webshell、HTTP/2-3 绕过。详见 [docs/redteam-exploitation.md](docs/redteam-exploitation.md)。

## 1. 供应链与依赖

禁止：

- `curl | sh`、`wget | sh`、`bash <(curl ...)` 以及任何把远程内容直接交给解释器执行的写法。
- 构建期动态解析 pip/npm/bbot 等依赖（例如不锁版本的 `pip install`、`npm install`、`npx` 拉取、运行时下载并安装）。
- 未固定版本、未带完整性哈希、未提交锁文件的依赖进入构建。
- 无法证明来源、commit、diff 和维护者的新增或升级依赖。

必须：

- 依赖同时固定版本、完整性哈希和锁文件；Go 使用 `go.mod`/`go.sum`，npm 使用 `package-lock.json` 且只用 `npm ci`，Python 使用 `--require-hashes` 锁文件。
- 构建默认断网，或只访问白名单内部镜像；需要联网的步骤必须在构建记录中单独说明。
- 新增/升级依赖的 PR 必须附来源、固定版本、上游 commit、diff 摘要、维护者信息与审计结论。
- 容器基础镜像必须按 `@sha256:` digest 固定；不得使用浮动 tag。
- 不能证明完整性的依赖不得进入构建；发现后按发布阻断处理。

## 2. 遥测、分析与数据外泄

禁止：

- 任何未明确配置的遥测、分析 SDK、更新检查、匿名上报或远程日志。
- 把提示词、模型回复、目标地址、Cookie、令牌、凭据或任务证据发送给第三方。
- 在操作员不知情的情况下采集内容。

必须：

- Next.js 本地构建设置 `NEXT_TELEMETRY_DISABLED=1`。
- OpenTelemetry 默认关闭；只有显式配置 OTLP endpoint 才导出。GenAI 内容采集必须显式 opt-in，默认 `NO_CONTENT`。
- 更新检查只在同时设置 `ARTEX_UPDATE_CHECK=1` 与 `ARTEX_UPDATE_CHECK_URL` 时运行；Web 更新横幅只在构建时设置 `NEXT_PUBLIC_RELEASES_URL` 后显示链接。
- 所有外发数据必须在配置与文档中写明目的地、字段和关闭方法；没有例外。

## 3. 隐藏接口、凭据与远程控制

禁止：

- 隐藏 API、未文档化的后门路由、硬编码凭据/令牌、作者专属远程控制通道。
- 认证异常时放行（fail-open）、空 runner token 启动、默认监听非 loopback。
- 绕过人工审批、目标门禁或 scope 检查的代码路径。

必须：

- 认证与授权异常一律 fail-closed。
- `ARTEX_RUNNER_TOKEN` 为空时 runner 拒绝启动。
- 面板默认只绑定 loopback；需要对外时必须显式修改并保留 setup token 保护。
- Docker socket 与 runner 视为高权限边界：只挂载必要 socket，限制可访问容器与网络，禁止把 socket 暴露给任务容器。
- 任何隐藏接口或凭据一旦发现，按安全事件处理并阻止合并。

## 4. 出站流量、流量录制与上下文统计

禁止：

- 未显式设置 `EGRESS_MODE` 就启动 egress-guard。
- scope 为空时静默回退 `EGRESS_MODE=monitor`。
- 在操作员不知情的情况下开启本地流量录制或上下文统计。

必须：

- 出站流量必须显式 `EGRESS_MODE=enforce`；`monitor`/`off` 只能作为操作者明确选择的校准模式，并输出醒目警告。
- `EGRESS_MODE=enforce` 且 scope 为空时必须 fail-closed（阻断全部非 DNS 出站），不得自动降级。
- 本地流量录制与上下文统计必须明确告知操作员并由操作员开启；默认关闭或首次运行必须确认。
- 任何录制数据只保存在本地授权存储中，不得外传。

## 5. 发布门禁

每次发布必须全部满足，缺一不可：

- 依赖锁定与哈希：`go.sum`、`package-lock.json`、Python `--require-hashes` 锁文件齐全且校验通过；禁止 `go get`、`npm install`、无哈希 pip 安装进入构建。
- SBOM：生成 CycloneDX（或同等）SBOM 并随发布物归档。
- 完整性：发布物附 `SHA256SUMS`，并校验通过。
- 来源证明：构建 provenance 或签名（Sigstore/cosign、minisign 等）可验证。
- 可复现构建：在干净环境用相同输入构建两次，产物哈希一致；无法复现的差异必须记录原因并经操作者批准。
- 上游差异审查：对照固定上游 commit 审查全部差异，确认没有隐藏回传、后门、凭据或审批绕过。
- 无法证明来源或完整性的依赖不得进入构建。

详细清单见 [docs/RELEASE_GATES.md](docs/RELEASE_GATES.md)。

## 6. 数据、证据与安全事件

禁止：

- 提交真实目标、真实凭据、Cookie、模型会话、客户数据或未脱敏的测试证据。
- 提交 `.env`、私钥、生产配置或任何可直接使用的访问令牌。

必须：

- 测试数据一律使用保留域名（`example.com`、`example.org`）、合成凭据和脱敏证据。
- 发现向第三方回传数据、未经人工确认的执行路径或绕过审批的代码，立即阻止合并，按安全事件处理：隔离分支、保留证据、通知操作者、审计影响范围。
- 安全事件处理期间不得继续发布，直到根因修复并完成回归验证。

## 变更控制

- 所有涉及依赖、构建、遥测、认证、出站流量、发布流程的变更，必须在 PR 描述中逐条对照本基线。
- 基线本身只能由操作者批准后修改；降低约束的 PR 默认拒绝。
- 本文件与 `CLAUDE.md` 冲突时，以本文件为准。
