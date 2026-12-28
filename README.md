# RulePilot
Intelligent Shadowrocket Rule Management

面向 Shadowrocket 的模块化规则管理与本地日志审计项目。目标是在隐私、分流准确性、访问性能、广告过滤与长期维护之间取得平衡。不提供代理节点或账号。

## 设计原则
- 明确域名分流优先，IP/GEOIP 补充；保留必要的安全与兼容性例外。
- 区分直连和代理 DNS 路径，避免意外回退；不承诺零泄漏。
- 公共规则独立更新，避免覆盖本地定制。
- 不以规则数量、FINAL 比例或主观评分作为唯一目标。
- 默认不启用 HTTPS 解密，不收集访问日志或节点凭据。

## 当前状态
已发布 V3.2.10 公开测试版（尚非稳定版）。在 V3.2.9 基础上增加：穿山甲 / 巨量引擎分析 / Menta / 趣盟广告 SDK 的拦截，ecombdpage 与部分 iTunes 主机直连，以及个推推送域名直连（兼容优先）。DNS、IPv6、MITM 未改。审计报告见 `docs/audit/v3.2.8.md`。实际业务效果待真机复测。

```
https://raw.githubusercontent.com/BLh1raeth/RulePilot/main/preview/RulePilot.conf
```

公开版本基于更新后的 Johnshall 快照，并非个人 V3.1 文件的逐字复制。该配置的衍生内容按 CC BY-SA 4.0 发布，第三方远程规则保留原许可证。客户端编译、远程规则冲突、DNS 出口与实际业务可用性仍待验证。

## 路线图
1. 规则来源清单与独立模块结构。
2. 本地 SQLite 日志审计，区分路由模式和节点切换。
3. 冲突验证、回归测试及可重复构建。
4. 审核候选配置、版本发布和回滚。
5. 上游更新检查；不未经审核自动修改正在运行的配置。


## 离线规则检查
`tools/harness` 在本机模拟 Shadowrocket 的自上而下首次匹配（展开远程 RULE-SET / DOMAIN-SET），并检查非法 CIDR、精确重复、规则遮蔽和一批代表性域名的预期策略。静态检查不能替代真机、DNS 泄漏或客户端编译测试。远程列表缓存在 `tools/harness/cache/`（已 gitignore）。存在 fail 时退出码为 1。

```
python3 -m tools.harness check preview/RulePilot.conf
python3 -m tools.harness check preview/RulePilot.conf --json report.json
python3 -m tools.harness check preview/RulePilot.conf --offline
python3 -m tools.harness match preview/RulePilot.conf metrics.mzstatic.com
python3 -m unittest tests.test_harness tests.test_audit
```

每次推送到 `main` / `v3.3/**` / `canary` 以及针对 `main` 的 PR 都会跑 GitHub Actions（可重复构建、单元测试、harness 检查、策略差异）。本机也可跑上述 `check --json`。

## 许可
RulePilot 以 Creative Commons Attribution-ShareAlike 4.0 International（[CC BY-SA 4.0](LICENSE)）发布。衍生自 [Johnshall / Moshel](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever) 的广告规则（`rulesets/ads.list`）按相同许可证署名发布。通过 URL 引用的第三方远程规则集不在本仓库再分发，仍适用其原许可证（见下）。

## 来源与致谢
- [Johnshall](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)（Moshel 与 Johnshall）：原型的基础与广告规则来源，CC BY-SA 4.0。
- [blackmatrix7](https://github.com/blackmatrix7/ios_rule_script)：专项规则集（SteamCN、AdvertisingLite、GitHub、YouTube、Telegram、Google），GPL-2.0；仓库已归档，URL 固定到具体 commit，不视为持续维护的来源（原 `China_Domain` 已于 V3.2.16 下线）。
- [poohyeban](https://github.com/poohyeban/shadowrocket-rules)：China-v2fly 国内域名列表，MIT（数据源 v2fly，MIT）；URL 固定到具体 commit，按脚本定期检查更新。
- [Perfect Rules](https://github.com/n0de-sudo/Perfect-Rules)：架构参考。
- [AppleFlow](https://github.com/Kianuni/AppleFlow)：Apple Intelligence / PCC / 中文 Siri 分流架构与实测参考（v1.0.3，2026-12-19），MIT。
- [SurgeRule](https://github.com/legolasljl/SurgeRule)：Apple-AI 域名证据分级与排除清单的交叉校验参考；该仓库无许可证，未复制其内容，域名逐条独立溯源至 Apple 101555 等公开来源。

本项目以 [CC BY-SA 4.0](LICENSE) 发布。Johnshall 广告规则的衍生内容（`rulesets/ads.list`）同样按 CC BY-SA 4.0 署名发布。blackmatrix7（GPL-2.0）与 poohyeban（MIT）的远程规则集通过固定 SHA 的 URL 引用，不在本仓库再分发，保留原许可证。来源、修订与许可证记录在 `src/remote-pins.json` 与 `src/rulesets/ads/upstream.json`；Apple Intelligence 相关上游（AppleFlow、SurgeRule）的来源与许可证审查记录见 [docs/maintenance.md](docs/maintenance.md) 第 7 节。

## 隐私与反馈
仅提交脱敏后的最小复现信息（必要域名、匹配策略、预期策略、客户端版本）。不要提交原始日志、完整 URL、节点凭据、订阅链接、证书或个人网络信息。静态测试不能替代真实客户端验证。

## 渠道（V3.3 起）

| 渠道 | 订阅地址 | 说明 |
|---|---|---|
| preview（稳定） | `https://raw.githubusercontent.com/BLh1raeth/RulePilot/main/preview/RulePilot.conf` | 当前使用中的配置，内容不随 V3.3 改变 |
| canary（测试） | `https://raw.githubusercontent.com/BLh1raeth/RulePilot/canary/canary/RulePilot.conf` | 新架构：规范模块顺序 + 固定 SHA 的审核版广告规则集；与 preview 策略差异为 0 |

维护流程、例外表格式、规则集升级与回滚见 [docs/maintenance.md](docs/maintenance.md)。
