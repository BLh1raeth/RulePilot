# RulePilot 维护规范（V3.3 起）

本文件是人工与 AI 维护者的统一操作标准。与 AGENTS.md 冲突时以 AGENTS.md 的安全/隐私条款为准。

## 1. 唯一事实来源（source of truth）

| 路径 | 作用 |
|---|---|
| `src/targets.json` | 每个发布目标（preview / canary / 规则集）的输出路径与拼接顺序 |
| `src/general/*.conf` | `[General]` 段与 `[Rule]` 开头。DNS / IPv6 / 更新地址只在这里改 |
| `src/rules/NN-*.list` | 规则模块，一个文件一个模块，文件内含模块标题注释 |
| `src/tail.conf` | `[URL Rewrite]` 与 `[MITM]`（MITM 默认关闭） |
| `src/exceptions.tsv` | 手写例外（模块 00–06）唯一来源，见 1a |
| `src/expectations.tsv` | 手写回归期望；`tools/harness/expectations.tsv` 是生成物 |
| `preview/RulePilot.conf`、`canary/RulePilot.conf`、`tools/harness/expectations.tsv` | **生成物**，禁止手改；由 `scripts/build.py` 生成 |
| `baseline/<版本>/` | 冻结的回归基线：原样配置 + `manifest.json`（sha256、远程集 URL/ETag/sha256/条目数/上游 commit） |
| `baseline/CURRENT` | CI 使用的基线名 |
| `baseline/approved-changes.tsv` | 当前 PR 相对基线**已批准**的策略变化 |

## 1a. 手写例外：`src/exceptions.tsv`

模块 00–06（以及从 01 拆出的 01a：Apple 账户/商店/设备直连）不再有 `.list` 文件，全部由 `src/exceptions.tsv` 生成，规则与回归期望同源。

| 列 | 含义 |
|---|---|
| `module` | 模块 id（`00`…`06`、`01a`） |
| `kind` | `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `IP-CIDR(6)`；或 `MODULE`（模块标题，输出 `# 值`）、`NOTE`（说明注释，输出 `# 值`，同时是其后规则的理由）、`BLANK`（空行） |
| `value` | 主机 / 后缀 / 注释文本 |
| `policy` | `DIRECT` / `PROXY` / `REJECT` |
| `expect` | 期望的实际生效策略；留空 = 与 `policy` 相同 |
| `level` | 期望不符时 `fail` 或 `warn` |
| `purpose` | 用途分类（如 `compat-exception`、`apple-account-direct`） |
| `rationale` | 额外理由（主理由写在上方的 `NOTE` 行，会进入配置注释） |
| `evidence` | 证据：引入提交、审计文档、日志审计说明（不得含原始日志/URL/节点） |
| `added` | 引入版本与日期，如 `V3.2.8 2026-12-04` |

规则行要求 `purpose`、`evidence`、`added` 非空；重复规则、未知策略会使构建失败。`src/expectations.tsv` 是手写期望；构建把它与例外表生成的期望（每条 DOMAIN/SUFFIX 一条，SUFFIX 另加 `rp-probe.` 子域）合并写入 `tools/harness/expectations.tsv`，二者矛盾时构建失败。

新增例外：在对应模块的 `NOTE` 下加一行 → `python3 scripts/build.py` → `approved-changes.tsv` 登记该策略变化 → PR。

## 1b. 模块顺序约束

`src/targets.json` 的 `order_constraints` 记录了经策略 diff 证明的先后关系（违反即构建失败），例如：
- 07 旧版海外兼容必须在 08/10 广告之前（否则 90 个探针变化：adobe/amazon/go.com/aol 等）；
- 08/10 广告必须在 11 海外服务、12–15 国内、16 远程分流之前（87 / 1529 个探针）；
- 01 定向广告必须在 02/03 Apple 之前（metrics.mzstatic.com、securemetrics.apple.com.cn）；
- 09 SteamCN 必须在 11 之前（cm.steampowered.com 等直连）；
- 00 / 06 例外必须在全部广告之前。

模块标题里的数字是模块 id，不是位置。canary 采用规范顺序：例外(00, 01a, 06, 05) → 定向广告 01 → Apple 02–04 → Steam CN 09 → 旧版海外 07 → 广告快照 08 → AdvertisingLite 10 → 海外服务 11 → 国内 12–15 → 远程分流 16 → IP 17 → FINAL 18；与 preview 的策略 diff 为 0。

## 2. 构建

```sh
python3 scripts/build.py           # 生成全部目标
python3 scripts/build.py --check   # 只校验：生成物与 src/ 不一致则退出码 1
```
构建只做字节拼接与 lint（禁止 `ca-p12` / `ca-passphrase` / `[Proxy]` 等内容；必须含 `[General]`、`[Rule]`、`[MITM]`；最后一条规则必须是 `FINAL`）。不联网、不写时间戳：同样的 `src/` 必然得到同样的字节。

## 3. 测试与门禁

```sh
python3 -m unittest discover -s tests                       # 单元测试（离线、合成样例）
python3 -m tools.harness check preview/RulePilot.conf       # 静态检查 + 期望（展开远程集）
python3 scripts/bump_remote_pins.py --rewrite-conf baseline/$(cat baseline/CURRENT)/RulePilot.conf /tmp/baseline-pinned.conf
python3 -m tools.harness diff /tmp/baseline-pinned.conf preview/RulePilot.conf \
    --approved baseline/approved-changes.tsv                # 策略差异门禁（基线按固定 SHA 展开远程集）
python3 -m tools.harness match preview/RulePilot.conf example.com
python3 -m tools.harness replay preview/RulePilot.conf /本地/日志.tsv   # 仅本地，见第 6 节
```

`diff` 的语料 = 新旧两份配置展开后（含远程集）的全部 DOMAIN/SUFFIX 值、每个 SUFFIX 的 `rp-probe.` 子域、每个 KEYWORD 的探针、每个 IP-CIDR 的网络/广播地址、GEOIP 国家探针、全部期望主机与固定附加主机。任何一个探针的策略变化且未列入 `approved-changes.tsv` 即失败。两份配置使用同一份远程集内容，因此 diff 只反映本仓库的改动。
冻结基线文件仍保留当时的分支 URL；比较前用 `bump_remote_pins.py --rewrite-conf` 把其中尚未固定的分支 URL 改写为该基线 `manifest.json` 里记录的 `pinned_raw_url`（已有的 SHA 引用保持不变）。这样上游列表的日常变动、以及本 PR 对 `src/remote-pins.json` 的 bump，都不会被误算进基线一侧。

GitHub Actions（`.github/workflows/ci.yml`）的 4 个必需检查：
- `build-reproducible`：`build.py --check`、基线 sha256 与 manifest 一致、隐私扫描（禁止 db/log/证书/节点链接）。
- `unit-tests`
- `harness-check`：每个配置目标 0 fail。
- `policy-diff`：每个配置目标相对 `baseline/CURRENT` 无未批准变化。

## 4. PR 流程（main 已开启分支保护）

1. 从 main 切分支（`fix/...`、`v3.x/...`）。只改 `src/`、工具、文档；然后 `python3 scripts/build.py`。
2. 有意的策略变化写入 `baseline/approved-changes.tsv`：`主机或.后缀<TAB>旧策略<TAB>新策略<TAB>理由`（`.example.com` 覆盖其本身与全部子域，策略可写 `*`）。
3. 本地跑第 3 节全部命令，`gh pr create`，等 4 个检查通过。
4. **合并必须由仓库所有者审核**；AI 维护者不得自行合并到 main，也不得强推。
5. 发版后：更新版本号与 CHANGELOG；`python3 scripts/freeze_baseline.py vX.Y.Z` 冻结新基线；`echo vX.Y.Z > baseline/CURRENT`；清空 `approved-changes.tsv` 的数据行（与发版同一 PR 或紧随其后的 PR）。

## 4a. 广告规则集 `rulesets/ads.list`（canary 起使用）

来源：Johnshall/Shadowrocket-ADBlock-Rules-Forever `sr_cnip_ad.conf`，许可证 **CC BY-SA 4.0**（上游 LICENSE 文件原文），允许再分发，前提是署名并以相同许可证发布；`rulesets/ads.list` 头部带署名和许可证声明。上游 `release` 分支每天被强推成单个提交，**上游 commit 不可长期固定**，因此固定的是文件的 git blob SHA（`src/rulesets/ads/upstream.json`），持久副本就是本仓库审核过的 `rulesets/ads.list`。

- 生成（离线、确定性）：`python3 scripts/build.py` 由 `src/rulesets/ads/upstream.json`（固定信息）+ `upstream.list`（从固定 blob 提取的上游输入，已提交，CC BY-SA 允许再分发）+ `delta.tsv` 生成 `rulesets/ads.list`，`--check` 一并校验。
- 联网只在刷新上游时：`python3 scripts/update_ads_ruleset.py` 取固定 blob、校验 SHA、重新提取 `upstream.list`；`--check` 只校验 `upstream.list` 与固定 blob 一致（不写文件；取不到 blob 退出 2）。`--check` 与 `--bump` 不能同时使用；`--bump` 在 delta 校验通过后才写 `upstream.json`。
- 审核差异 `delta.tsv`：`op(add/remove)<TAB>rule<TAB>after<TAB>reason<TAB>ref<TAB>comment`，每行必须有理由与出处；删除项不在上游、或新增项已存在时脚本报错（防止 delta 过期）。
- 引用：canary 用 `RULE-SET,https://raw.githubusercontent.com/BLh1raeth/RulePilot/<40位提交SHA>/rulesets/ads.list,REJECT`，**禁止引用 main 或任何分支**。该提交必须被一个标签包含（当前 `ads-ruleset-v1`），以免 squash 合并或删分支后失效；**标签不得删除或移动**。`scripts/check_pins.py` 在 CI 中校验：提交存在、被标签包含、`git show <SHA>:rulesets/ads.list` 与工作区文件逐字节一致；harness 通过 `--map` 用检出的文件展开该规则集。

### 升级（bump）流程
1. 下载上游当前 `sr_cnip_ad.conf` 到仓库外：`curl -o /tmp/up.conf https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_cnip_ad.conf`
2. `python3 scripts/update_ads_ruleset.py --upstream /tmp/up.conf --bump`（校验 delta 后重写 `upstream.list` 与 `upstream.json`）。若报"remove … not in upstream"，说明上游已删除该条：删掉对应 delta 行再运行。
3. `python3 scripts/build.py`，然后 `git diff --stat rulesets/ads.list` 审阅新增/删除域名；需要保持直连/代理的服务域名加 delta `remove` 行或在 `exceptions.tsv` 加例外。
4. 提交 `src/rulesets/ads/` 与 `rulesets/ads.list` → 对该提交打新标签 `ads-ruleset-vN` 并推送 → 把 `src/rules/08-ads-ruleset.list` 中的 SHA 改成该提交 → `python3 scripts/build.py` → policy diff；预期的新拦截写入 `approved-changes.tsv` → PR。

### 拉取失败的行为
- Shadowrocket：远程规则集拉取失败时继续使用本地缓存的上一版；**首次安装且从未拉取成功**时该规则集为空，即广告不被拦截（仅广告"放行"，不影响直连/代理分流）。固定 SHA 的 URL 内容不变，因此缓存永不过期失配。
- harness / CI：`check` 对拉取失败或空内容报 `fail`；`diff` 拒绝在远程集不可用时给结论（退出非零），两侧共用同一次拉取结果。本仓库自引用的规则集在 CI 中从检出读取，不依赖 raw CDN。`update_ads_ruleset.py --check` 在上游 blob 不可得时退出 2，CI 只给 warning（已提交副本即审核版本）。

### 回滚
回滚必须让固定 SHA、生成物和来源三者一致（`check_pins.py` 会拒绝不一致）：
```sh
git checkout ads-ruleset-v1 -- src/rulesets/ads rulesets/ads.list   # 恢复上一版的来源、delta 与生成物
# 把 src/rules/08-ads-ruleset.list 中的 SHA 改回 ads-ruleset-v1 指向的提交：git rev-list -n1 ads-ruleset-v1
python3 scripts/build.py && python3 scripts/check_pins.py
```
然后跑 policy diff 并开 PR。紧急情况下也可以让 canary 改回内嵌的 `rules/08-ads-johnshall.list`（在 `src/targets.json` 里换回该 part）。

## 4b. canary 渠道

- 文件 `canary/RulePilot.conf`，`update-url` 指向 `canary` 分支：`https://raw.githubusercontent.com/BLh1raeth/RulePilot/canary/canary/RulePilot.conf`。
- 只从实验分支发布：审核后 `git push origin <实验分支>:canary`（快进；禁止强推）。`preview/RulePilot.conf` 及其 URL 不受影响。
- canary 与 preview 的 `[General]` 只差 `update-url`（DNS/IPv6/MITM 由单元测试锁定），策略差异必须为 0 或列入 `approved-changes.tsv`。

## 4c. 第三方远程集（SHA 固定）

清单与固定 SHA 在 `src/remote-pins.json`。`scripts/bump_remote_pins.py --sync` 把其中的 URL 写回 `src/rules/*.list`。配置里禁止再引用 `master` / `main` 这类会移动的分支名。

| 远程集 | 仓库状态 | 许可证 | 策略 |
|---|---|---|---|
| blackmatrix7 SteamCN / AdvertisingLite / GitHub / YouTube / Telegram / Google | ios_rule_script **已归档** | GPL-2.0 | URL 已固定到各文件最后一次修改的 commit；`bump: false`，例行任务不得自动升级。长期需替换为维护中的来源（单独做覆盖与许可证对比）；原 `China_Domain` 已于 V3.2.16 下线 |
| poohyeban China-v2fly-Domain | 活跃（每日更新） | MIT（数据源 v2fly，MIT） | URL 已固定到 commit；`bump: true`。国内新域名要等例行 bump PR 合并后才生效 |

### 检查与升级（bump）

```sh
python3 scripts/bump_remote_pins.py --check           # 本地一致性 + 与上游 tip 比较
python3 scripts/bump_remote_pins.py --check --offline # 只检查 json 与 src 是否一致
# --check 退出 0：已是最新；退出 2：bumpable 的 pin 有更新；退出 1：出错
python3 scripts/bump_remote_pins.py --bump            # 升级所有已变动的 bump:true 项（当前即 china-v2fly）
python3 scripts/bump_remote_pins.py --bump china-v2fly
```

`--bump` 会：取该文件在跟踪分支上的最新 commit → 校验内容并更新 `remote-pins.json` 与引用它的 list → `python3 scripts/build.py` → 对 `HEAD:preview/RulePilot.conf`（可用 `--against` 覆盖）做 harness 策略差异。不提交、不填写 `approved-changes.tsv`、不开 PR。

退出码：`0` 无需升级或升级后 0 条未批准策略变化；`1` 出错；`3` 已改文件但存在未批准策略变化，必须人工审阅后开 PR。

归档来源（blackmatrix7）即使上游 tip 有变化也不会被 `--bump` 改写。

### 例行任务应运行的命令

每周（或每日检查里每周一次）在最新 `main` 上：

```sh
python3 scripts/bump_remote_pins.py --check
# 若退出码为 2：
python3 scripts/bump_remote_pins.py --bump
# 然后：本地单元测试 + harness check；把 src/remote-pins.json、被改写的 list 与生成物提交到
# 分支 bump/china-v2fly-<短SHA>，用 gh pr create 开 PR，等待所有者审核。不得直推 main。
# 若 --bump 退出 3，在 PR 正文附上策略差异，不要把变化写入 approved-changes.tsv，除非所有者明确批准。
```

`--check` 在退出 0 或网络失败以外的退出 1 时不应开 PR。上游 blob 暂不可用时视为检查失败并改日重试，不要回退固定 SHA。

## 4d. 日常例行任务

每周按 4c 运行 `python3 scripts/bump_remote_pins.py --check`，退出 2 时再 `--bump` 并开 PR。

main 已开启分支保护（含管理员）。例行任务不能再直推 main：发现明确错误时切 `fix/<日期>-<主题>` 分支 → 修改 `src/` → 构建 → 本地全量检查 → `gh pr create` → 报告 PR 链接，等待所有者审核合并。

## 5. 回滚

- 配置回滚：`git revert <合并提交>` 走 PR；或者把 `src/` 恢复为某个基线（`baseline/<版本>/RulePilot.conf` 是可直接使用的原样文件）。
- 手机端临时回滚：订阅已有的 SHA 固定地址 `https://raw.githubusercontent.com/BLh1raeth/RulePilot/<commit>/preview/RulePilot.conf`。

## 6. 日志回放（隐私）

`replay` 接受 Shadowrocket SQLite 导出（表 `logging(url, ua, result, type, created)`）或 TSV/CSV（表头含 `host`，可选 `ip`、`observed`、`count`）。只读取主机名，URL 会被截成主机；`ROUTING` 全局模式记录计为 `excluded-global`，不计入误分流。

**真实日志只能放在仓库外的本地路径，绝不提交**；测试只用 `tests/fixtures` 里的合成样例。CI 会拒绝被跟踪的 `.db/.sqlite/.log/.har/.pcap/.p12/.pem/.key` 文件。

## 7. 上游来源与许可证审查记录

### Apple Intelligence 分流（V3.2.12，2026-12-23 核查）

背景：V3.2.12 的 Apple Intelligence / ChatGPT 扩展分流规则参考了 AppleFlow
与 SurgeRule 两个社区项目。按 AGENTS.md「Upstream」要求，记录如下。

#### AppleFlow
- 来源：https://github.com/Kianuni/AppleFlow
- 参考版本：v1.0.3（2026-12-19 更新；2026-12-22 方案调研时 271 stars）
- 许可证：MIT（仓库根 LICENSE，Copyright (c) 2026 Kianuni，2026-12-23 核实）
- 维护状态：活跃维护（2026-12 更新频繁）
- 用途与审查结论：中文 Siri 直连 / PCC / ChatGPT 扩展分流架构与实测结论的
  主要依据；未整表复制其规则文件，域名逐条与 Apple 官方文档 101555 交叉
  核对后写入本仓库自有结构。MIT 允许再分发，保留署名即可（README「来源
  与致谢」），本仓库 CC BY-SA 4.0 发布与之兼容。

#### SurgeRule
- 来源：https://github.com/legolasljl/SurgeRule （参考文件 Apple-AI.list）
- 参考版本：无版本号；审查 revision 为 commit a18f5be10cceae460a9db567e010047a91330540（2026-12-19，方案调研 2026-12-22 时的最新提交），参考文件 permalink：https://github.com/legolasljl/SurgeRule/blob/a18f5be10cceae460a9db567e010047a91330540/Apple-AI.list
- 许可证：**无许可证文件，README 亦无许可声明**（2026-12-23 核实：
  LICENSE/LICENSE.md/LICENSE.txt/COPYING 均 404，README 无 license 字样）
  → 默认版权保留，不可整表复制或再分发其列表与注释。
- 维护状态：活跃（带校验脚本 scripts/validate_rulesets.py）
- 用途与审查结论：仅作交叉校验与反面排除对照（证据分级、负向排除清单），
  未复制其文件内容；V3.2.12 中每条域名均可独立溯源至 Apple 101555、
  AppleFlow（MIT）、v2fly/hagezi 等公开来源或本仓库既有规则，域名本身为
  事实性信息。`src/exceptions.tsv` 证据列中「SurgeRule」字样表示交叉核对
  来源，不构成对其受版权保护表达的再分发。若将来要直接引用其列表内容，
  须先取得作者许可或等其补许可证。
