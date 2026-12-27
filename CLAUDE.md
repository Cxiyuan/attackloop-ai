# 项目开发规则

本仓库是 ARTEX 的自有二次开发副本，保留 AGPL-3.0 `LICENSE` 与上游署名。上游 GitHub 仓库元数据、远程与历史已移除，不要恢复。

## 强制安全基线

开始任何代码、依赖、构建或发布修改前，先阅读并遵守 [SECURITY_BASELINE.md](SECURITY_BASELINE.md)。它是**发布阻断条件**，不是建议。

不可协商的摘要：

- 禁止 `curl | sh`、构建期动态解析 pip/npm/bbot、未锁定或无哈希依赖。依赖必须固定版本、完整性哈希和锁文件；新增/升级必须审计来源、commit、diff 和维护者。
- 禁止任何未明确配置的遥测、分析 SDK、更新检查、匿名上报或远程日志。Next 构建设置 `NEXT_TELEMETRY_DISABLED=1`；OTEL 默认关闭；内容采集必须显式 opt-in；提示词、回复、目标、Cookie 和凭据绝不可外传。
- 禁止隐藏 API、硬编码凭据/令牌、作者专属远程控制通道。认证异常必须 fail-closed；`ARTEX_RUNNER_TOKEN` 必须非空；默认只绑定 loopback；Docker socket 与 runner 按高权限边界保护。
- 出站流量必须显式 `EGRESS_MODE=enforce`；空 scope 不得回退 `monitor`。本地流量录制和上下文统计必须明确告知并经操作员开启。
- 发布必须满足 [docs/RELEASE_GATES.md](docs/RELEASE_GATES.md)：依赖锁定与哈希、SBOM、SHA256、provenance/签名、可复现构建和上游差异审查。无法证明来源或完整性的依赖不得进入构建。
- 已知未关闭项见 `SECURITY_BASELINE.md` 第 0 节：第三方组件声明未签署（GPL/AGPL 组件见 `THIRD_PARTY_NOTICES.md`）、运行期 CVE、apt 无逐包版本断言、发布提交未签名、镜像仅 amd64、流水线与新 CI 尚未绿通、上游差异审查未自动化；`portscan` 在默认 executor 下不可用（masscan 需 root/`CAP_NET_RAW`）。发布门禁的勾选状态以 `docs/RELEASE_GATES.md` 为准，未绿通前不得勾选；"实现已入库"不等于已关闭。
- 不提交真实目标、凭据、Cookie、模型会话和测试证据。发现向第三方回传数据或绕过人工确认的代码，立即阻止合并并按安全事件处理。

## 已验证的环境开关

- `ARTEX_UPDATE_CHECK=1` 与 `ARTEX_UPDATE_CHECK_URL` 同时设置才启用更新检查。
- `NEXT_PUBLIC_RELEASES_URL` 只在构建时设置时用于更新横幅链接。
- `ARTEX_CONTEXT_TELEMETRY=1` 才开启上下文统计；默认关闭。
- `EGRESS_MODE` 无默认值；未设置时 egress-guard 启动失败，必须显式选择 `enforce`、`monitor` 或 `off`。
- OTEL 只在设置 `OTEL_EXPORTER_OTLP_ENDPOINT` 或 `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` 时启用；`OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT` 默认不采集内容。

## 开发与验证

- Go 模块路径仍为 `github.com/Autumn-27/artex`，并依赖 `github.com/BaaRai/Norma`。这是构建需要的外部依赖，不是仓库远程；不要擅自大改，变更前按供应链规则审计。
- 本地全量检查：`bash scripts/verify.sh --full`（需要 Go、Node、shellcheck 等）。
- egress 回归：`bash egress-guard/test_entrypoint_shim.sh`。
- 发布前逐项执行 [docs/RELEASE_GATES.md](docs/RELEASE_GATES.md)，不得跳过。
- 不要重新引入上游 `.github/`、远程、仓库链接或上游镜像地址；允许新增自有 CI，但必须满足安全基线与发布门禁。

## 变更审查

任何涉及依赖、构建、遥测、认证、出站流量或发布流程的变更，必须在 PR 描述中逐条对照 `SECURITY_BASELINE.md`。降低安全约束的变更默认拒绝，除非操作者给出书面批准。
