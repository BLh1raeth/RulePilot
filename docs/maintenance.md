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
python3 -m tools.harness diff baseline/$(cat baseline/CURRENT)/RulePilot.conf preview/RulePilot.conf \
    --approved baseline/approved-changes.tsv                # 策略差异门禁
python3 -m tools.harness match preview/RulePilot.conf example.com
python3 -m tools.harness replay preview/RulePilot.conf /本地/日志.tsv   # 仅本地，见第 6 节
```

`diff` 的语料 = 新旧两份配置展开后（含远程集）的全部 DOMAIN/SUFFIX 值、每个 SUFFIX 的 `rp-probe.` 子域、每个 KEYWORD 的探针、每个 IP-CIDR 的网络/广播地址、GEOIP 国家探针、全部期望主机与固定附加主机。任何一个探针的策略变化且未列入 `approved-changes.tsv` 即失败。两份配置使用同一份远程集内容，因此 diff 只反映本仓库的改动。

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

## 5. 回滚

- 配置回滚：`git revert <合并提交>` 走 PR；或者把 `src/` 恢复为某个基线（`baseline/<版本>/RulePilot.conf` 是可直接使用的原样文件）。
- 手机端临时回滚：订阅已有的 SHA 固定地址 `https://raw.githubusercontent.com/BLh1raeth/RulePilot/<commit>/preview/RulePilot.conf`。

## 6. 日志回放（隐私）

`replay` 接受 Shadowrocket SQLite 导出（表 `logging(url, ua, result, type, created)`）或 TSV/CSV（表头含 `host`，可选 `ip`、`observed`、`count`）。只读取主机名，URL 会被截成主机；`ROUTING` 全局模式记录计为 `excluded-global`，不计入误分流。

**真实日志只能放在仓库外的本地路径，绝不提交**；测试只用 `tests/fixtures` 里的合成样例。CI 会拒绝被跟踪的 `.db/.sqlite/.log/.har/.pcap/.p12/.pem/.key` 文件。
