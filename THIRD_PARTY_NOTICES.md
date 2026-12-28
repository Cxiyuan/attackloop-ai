# Third-party notices / 第三方组件声明

本文件随 ARTEX 的容器镜像与发布物一起分发，列出其中包含的第三方组件、版本、许可证
与源码地址。凡标注 **待法务确认** 的条目，其许可证结论尚未由 owner 或法务签字确认；
不要把它当作已生效的法律声明。

**状态：草稿，未签署。** 生效条件见文末。

版本号取自本轮构建树（`Dockerfile*`、`deploy/*/package*.json`、`jepa_service/*`、
`requirements-*.lock`），与镜像内实际安装的版本一致；任一处升级后本文件必须同步更新，
否则视为过期。

## 1. Copyleft 组件（GPL / AGPL）

这些组件要求分发者提供对应源码。它们以独立可执行文件形式放在镜像里，由 ARTEX 通过
命令行调用（不链接、不修改 ARTEX 代码）。条款细节与"聚合/衍生"的定性由法务确认。

| 组件 | 版本 | 许可证 | 源码 / 许可 | 位置 | 备注 |
| --- | --- | --- | --- | --- | --- |
| gowitness | 3.1.1 | GPL-3.0 | https://github.com/sensepost/gowitness （LICENSE） | `/usr/local/bin/gowitness` | 本轮新增；bbot `gowitness` 模块调用；单文件二进制 |
| legba | 1.1.1 | GPL-3.0 | https://github.com/evilsocket/legba （LICENSE） | `/usr/local/bin/legba` | 本轮新增；bbot `legba` 模块调用 |
| medusa | 2.2-7+b1 | GPL-2.0 | https://github.com/jmk-foofus/medusa （LICENSE） / Debian copyright | apt 安装（`/usr/bin/medusa`） | 本轮新增；快照 pin；Debian 包内附完整版权文件 |
| masscan | 2:1.3.2+ds1-1 | AGPL-3.0（以 Debian `copyright` 为准，**待法务确认**） | https://github.com/robertdavidgraham/masscan | apt 安装（`/usr/bin/masscan`） | 本轮新增；**默认 executor 下不可用**，见第 4 节 |
| sqlmap | 1.9.9 | GPL-2.0 | https://github.com/sqlmapproject/sqlmap （LICENSE） | `/opt/sqlmap` | 既有；以子进程方式调用 |
| bbot | 3.1.0 | AGPL-3.0 | https://github.com/blacklanternsecurity/bbot （LICENSE） | venv `/opt/bbot`，wrapper `/usr/local/bin/bbot` | 既有；ARTEX 本身同为 AGPL-3.0 |

GPL 义务的履行方式：本仓库 `LICENSE` 为 AGPL-3.0；上表各组件的完整源码可从其
"源码 / 许可"地址按表中版本取得。镜像内 Debian 包（medusa、masscan）的
`/usr/share/doc/<pkg>/copyright` 保留原始版权与许可证全文，随镜像分发。

## 2. 宽松许可证 / 其它组件

| 组件 | 版本 | 许可证 | 源码 / 许可 | 位置 | 备注 |
| --- | --- | --- | --- | --- | --- |
| nuclei | v3.11.1 | MIT（**待法务确认**） | https://github.com/projectdiscovery/nuclei | `/usr/local/bin/nuclei` | 既有 |
| nuclei-templates | v10.5.1 | MIT（**待法务确认**） | https://github.com/projectdiscovery/nuclei-templates | `/opt/nuclei-templates` | 构建期烘焙，固定 commit |
| httpx | v1.12.0 | MIT（**待法务确认**） | https://github.com/projectdiscovery/httpx | `/usr/local/bin/httpx` | 既有 |
| subfinder | v2.17.0 | MIT（**待法务确认**） | https://github.com/projectdiscovery/subfinder | `/usr/local/bin/subfinder` | 既有 |
| katana | v1.8.0 | MIT（**待法务确认**） | https://github.com/projectdiscovery/katana | `/usr/local/bin/katana` | 既有 |
| ffuf | v2.3.0 | Apache-2.0（**待法务确认**） | https://github.com/ffuf/ffuf | `/usr/local/bin/ffuf` | 既有 |
| dalfox | v3.2.4 | MIT（**待法务确认**） | https://github.com/hahwul/dalfox | `/usr/local/bin/dalfox` | 既有 |
| fingerprintx | 1.1.4 | **待法务确认** | https://github.com/praetorian-inc/fingerprintx | `/usr/local/bin/fingerprintx` | 本轮新增；上游已归档，源码仍可取 |
| retire.js (retire) | 5.3.0 | Apache-2.0（**待法务确认**） | https://github.com/RetireJS/retire.js | `/opt/bbot-deps/tools/retirejs`（npm lock，35 包） | 本轮新增；bbot `retirejs` 模块调用 |
| Node.js（tools 阶段下载） | 22.23.4 | MIT | https://github.com/nodejs/node | `/opt/bbot-deps/tools/node` | 既有；retire.js 使用 |
| Node.js（基础镜像 `node:22-bookworm-slim`） | 见镜像 digest | MIT | https://github.com/nodejs/node | main 镜像的 web 构建阶段 | 既有；构建期使用，不进运行镜像 |
| Node.js（基础镜像 `node:24.22.1-bookworm-slim`） | 24.22.1 | MIT | https://github.com/nodejs/node | `Dockerfile.mcp-rea` 运行阶段 | 既有 |
| Playwright | 1.65.1 | Apache-2.0（**待法务确认**） | https://github.com/microsoft/playwright | `/opt/playwright-tools` | 既有 |
| @playwright/cli | 0.1.25 | Apache-2.0（**待法务确认**） | https://github.com/microsoft/playwright-cli | 同上 | 既有 |
| @playwright/mcp | 0.0.86 | Apache-2.0（**待法务确认**） | https://github.com/microsoft/playwright-mcp | 同上 | 既有 |
| Chromium for Testing（Playwright 归档） | 159.0.8154.6（revision 1255） | BSD-3-Clause 及大量第三方许可证，**待法务确认** | https://cdn.playwright.dev/builds/cft/159.0.8154.6/ | `/root/.cache/ms-playwright` | 本轮由六份固定归档（URL+SHA-256）安装；归档内附带的许可证文件需逐份归档确认 |
| Chromium（Debian 包） | 156.0.8078.159-1~deb12u1 | 多许可证（BSD/LGPL 等），**待法务确认** | Debian `chromium` 包 copyright | apt 安装 | bbot `gowitness`（arm64 路径）使用 |
| Frida | 17.23.2 | wxWindows Library Licence（**待法务确认**） | https://github.com/frida/frida | `Dockerfile.worker` 内安装 | 既有 |
| frida-tools | 14.11.0 | wxWindows Library Licence（**待法务确认**） | https://github.com/frida/frida-tools | 同上 | 既有 |
| Android platform-tools | 37.0.3 | Android SDK License（非开源，**待法务确认**） | https://developer.android.com/studio/terms | `Dockerfile.worker` / `Dockerfile.mcp-rea` | 既有；再分发条款需法务确认 |
| jadx-headless-mcp（jar） | 0.7.1 | **待法务确认** | https://github.com/1013503897/jadx-headless-mcp | `/opt/rea/jadx.jar` | 既有；内含 jadx（Apache-2.0） |
| SecLists（模块字典：SNMP community strings + 默认凭据表 ssh/ftp/telnet/vnc/mssql/mysql/postgres，共 8 个文件） | commit `9d4bac77227046b9dfb13f9caa4e5f0f96377e09` | MIT（**待法务确认**） | https://github.com/danielmiessler/SecLists/tree/9d4bac77227046b9dfb13f9caa4e5f0f96377e09 | `/opt/bbot-deps/data/seclists/` | 本轮烘焙；`deploy/bbot/data-lock.env` 固定 commit + 每个文件的 SHA-256 与字节数；`deploy/bbot/bbot.yml` 把 medusa/legba 的字典指向这些路径 |
| RetireJS `jsrepository-v4.json`（漏洞库） | commit `59fe6ea7f2349ceac1fcdfaefa5b499fb733d820`，667264 字节 | Apache-2.0（**待法务确认**） | https://github.com/RetireJS/retire.js/blob/59fe6ea7f2349ceac1fcdfaefa5b499fb733d820/repository/jsrepository-v4.json | `/opt/bbot-deps/data/retire/jsrepository-v4.json` | 本轮烘焙；`scripts/release/patch-bbot-modules.py` 让 retirejs 模块读本地库而不下载 |
| PyTorch（jepa sidecar） | 见 `jepa_service/requirements.lock` | BSD-3-Clause | https://github.com/pytorch/pytorch | 仅 `Dockerfile.jepa` | 既有；版本由 lock 固定 |
| Python 运行期依赖 | 见 `requirements-runtime.lock`、`requirements-bbot*.lock`、`requirements-frida.txt`、`jepa_service/requirements.lock` | 混合（Apache-2.0 / MIT / BSD / PSF 等） | 各包元数据 | 各镜像 | 完整清单见发布物中的 CycloneDX SBOM |
| ffuf 词表（4 文件 + `fetch-seclists.sh`） | 仓库内版本 | AGPL-3.0（ARTEX 自制，非第三方再分发） | 见 `wordlists/README.md` | `/opt/wordlists` | 既有；随镜像与 zip 分发 |

## 3. 与 SBOM 的关系

发布物里的 CycloneDX SBOM（`source.cyclonedx.json` 与六个镜像 SBOM）按组件给出
名称/版本/purl，是本文件的机器可读对应物。两者不一致时以 SBOM 为准并更新本文件。

## 4. 已知的可用性限制（不属于许可证问题）

- `portscan`（bbot 模块）在默认 executor 下**不可用**：masscan 需要 `root` 或
  `CAP_NET_RAW`，而 agent 进程以 uid 10001、`no-new-privileges` 运行。masscan 仍保留在
  镜像中，供将来经 owner 批准的特权路径使用；当前安全边界不变，也不提供提权包装。
- `medusa` / `legba` 的字典与 retire.js 的漏洞库不再需要在运行时联网：`deploy/bbot/data-lock.env`
  把 SecLists（commit `9d4bac7`）与 RetireJS `jsrepository-v4.json`（commit `59fe6ea`）按
  commit + SHA-256 + 字节数固定后烘焙到 `/opt/bbot-deps/data`，`deploy/bbot/bbot.yml` 与
  `scripts/release/patch-bbot-modules.py` 让模块读本地路径。nuclei 模板同样在构建期烘焙。
  仍要联网的只有目标本身的探测流量。
  这条已由 release dry-run 证明：main 镜像的 `RUN --network=none` 断网 dry-run 在 run
  52204856803 与 52213371755 中两次都通过（`check-bbot-dry-run.py` 对 Setup 失败与
  `[ERRR]`/`[CRIT]` 记录一律判红）。法务签字前仍不得对外声称"第三方合规已确认"，但"模块
  数据已离线化"这一点有构建证据。

## 5. 生效条件

- 本文件由 owner 与法务审阅并书面签字后生效；**当前未签署**，签字前不得对外声称第三方
  合规已经确认。
- GPL/AGPL 组件的源码获取方式（第 1 节）在签字时一并确认；若法务认为某一组件属于
  衍生作品，需按其结论调整分发方式（例如提供源码镜像或改为外部依赖）。
- 每次新增或升级第三方组件都必须更新本文件并把新条目加入第 2 节的"待法务确认"清单，
  直到法务给出结论。
