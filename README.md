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
已发布 V3.2.4 公开测试版（尚非稳定版）。保留此前兼容修复，新增阿里云 HTTPDNS、Apple 服务精确直连及 Meta 服务分类；本轮运行效果与隐私影响仍待真机确认。首次添加以下远程配置地址，后续可在 Shadowrocket 配置菜单中更新。请保留此前可用配置用于回退。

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

## 来源与致谢
- [Johnshall](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)：原型的基础与广告规则来源，CC BY-SA 4.0。
- [blackmatrix7](https://github.com/blackmatrix7/ios_rule_script)：专项规则集参考，GPL-2.0；已归档，不视为持续维护的来源。
- [Perfect Rules](https://github.com/n0de-sudo/Perfect-Rules)：架构参考。

第三方数据的许可、署名与来源须分别记录；在核查完成前不提交完整第三方规则快照。项目自身许可待确定。

## 隐私与反馈
仅提交脱敏后的最小复现信息（必要域名、匹配策略、预期策略、客户端版本）。不要提交原始日志、完整 URL、节点凭据、订阅链接、证书或个人网络信息。静态测试不能替代真实客户端验证。
