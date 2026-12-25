# 发布门禁清单

> 本清单是 [SECURITY_BASELINE.md](../SECURITY_BASELINE.md) 第 5 条的执行版本。
> 任一项失败或无法证明，发布即被阻断；不得以"先发布、后补证明"方式绕过。

## 1. 发布前置条件

- [ ] 工作区干净，发布提交已签名或带有可验证的来源。
- [ ] 已比对固定上游 commit 与当前发布树，差异逐项审查完毕。
- [ ] 没有真实目标、凭据、Cookie、模型会话或未脱敏证据进入提交。
- [ ] `SECURITY_BASELINE.md` 的"尚未关闭的发布阻断项"全部关闭，或有操作者书面例外。

## 2. 依赖锁定与完整性

- [ ] Go：`go mod verify` 通过；`go.sum` 完整；构建不执行 `go get`。
- [ ] npm：存在 `web/package-lock.json`；构建只用 `npm ci`；不执行 `npm install` 或运行时 `npx` 拉取。
- [ ] Python：所有安装使用 `--require-hashes` 锁文件；没有无哈希的 `pip install`。
- [ ] bbot：只从固定版本、带哈希的锁文件安装；禁止构建期动态解析或在线升级。
- [ ] 容器基础镜像全部按 `@sha256:` digest 固定。
- [ ] 新增/升级依赖附来源、commit、diff、维护者与审计结论。
- [ ] 构建在断网环境或白名单内部镜像中成功完成；联网步骤逐项记录原因。

## 3. 安全行为验证

- [ ] `bash scripts/verify.sh --full` 通过（需要 Go、Node、shellcheck 等工具）。
- [ ] `bash egress-guard/test_entrypoint_shim.sh` 通过，验证 `EGRESS_MODE` 未设置即失败、空 scope 不回退 `monitor`。
- [ ] 认证异常 fail-closed；空 `ARTEX_RUNNER_TOKEN` 无法启动 runner。
- [ ] 面板默认绑定 loopback；Docker socket 只暴露给 runner 所需的最小范围。
- [ ] 更新检查、OTEL、上下文统计、流量录制均为显式开启；内容采集默认 `NO_CONTENT`。
- [ ] 构建路径中存在 `NEXT_TELEMETRY_DISABLED=1`。
- [ ] 全仓库审查没有 `curl | sh`、硬编码凭据、隐藏 API 或绕过审批的路径。
- [ ] 秘密扫描（gitleaks、trufflehog 或同等工具）无未批准命中。

## 4. 发布物与证明

- [ ] 生成 SBOM（CycloneDX 或同等格式），覆盖 Go、npm、Python 与容器基础镜像，并随发布物归档。
- [ ] 生成 `SHA256SUMS`，并在发布后重新校验通过。
- [ ] 生成构建 provenance 或对发布物签名（Sigstore/cosign、minisign 等），提供验证命令。
- [ ] 两套干净环境使用相同输入各构建一次，产物哈希一致；差异已记录原因并经操作者批准。
- [ ] 发布说明写明版本、上游基线 commit、差异摘要、依赖变更与已知风险。

## 5. 发布决策

- [ ] 以上全部通过。
- [ ] 发布负责人明确确认"无未关闭的安全阻断项"。
- [ ] 任何例外都有操作者书面批准、范围与到期时间。

## 当前已知阻断项

以下项目在导入快照中仍未关闭，发布前必须处理：

1. `Dockerfile` 运行期 pip 包缺少 `--require-hashes` 锁文件。
2. 全局 npm Playwright 组件缺少完整性哈希/锁文件。
3. apt 软件包未按版本固定。
4. `traffic_capture` 默认仍为 `true`，尚未改为显式开启。
5. 发布流水线（SBOM、SHA256、provenance/签名、可复现构建、上游差异审查）尚未重建。
6. 本门禁尚未接入 CI。
