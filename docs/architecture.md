# RulePilot architecture (V3.3)

Status: `preview/RulePilot.conf` is the stable channel. `canary/RulePilot.conf` is the V3.3 test channel. Both are generated from `src/` and are policy-identical to the frozen baseline `baseline/v3.2.9` unless a change is listed in `baseline/approved-changes.tsv`.

## Source layout

```
src/general/{preview,canary}.conf   [General] + "[Rule]" (DNS, IPv6, update-url)
src/exceptions.tsv                  modules 00-06 + 01a: hand-written exceptions with evidence
src/rules/NN-*.list                 other modules (07 legacy overseas, 08 ad snapshot / pinned ad set, 09 Steam CN, 10-18)
src/rulesets/ads/                   upstream pin, extracted upstream input, review delta -> rulesets/ads.list (built offline)
src/expectations.tsv                hand-written regression expectations
src/targets.json                    targets (parts in order) + proven order_constraints
src/tail.conf                       [URL Rewrite] + [MITM] (disabled)
```
`scripts/build.py` concatenates the parts byte-for-byte; `--check` fails on any drift.

## Ordering (canary, normalized)

1. Narrow exceptions: 00 compatibility, 01a Apple account/store/device, 06 business, 05 diagnostics.
2. 01 targeted advertising and attribution.
3. 02-04 Apple system / store / region-sensitive.
4. 09 Steam mainland downloads (Steam CN DIRECT + SteamCN set).
5. 07 legacy overseas compatibility (must precede the ad sets).
6. 08 ad snapshot (pinned `rulesets/ads.list`), 10 AdvertisingLite.
7. 11 overseas AI/communication/media/developer (incl. Steam PROXY lines).
8. 12-15 domestic modules.
9. 16 remote routing supplements (GitHub/YouTube/Telegram/Google PROXY, China-v2fly, China_Domain DIRECT).
10. 17 IP rules (no-resolve), GEOIP, 18 FINAL.

Preview keeps the historical order (00-18). Each must-precede relation is listed with its evidence in `order_constraints` and enforced by the build; the canary order has a policy diff of 0 against preview.

## Verification

`tools/harness` simulates Shadowrocket first-match with remote sets expanded: `check` (syntax, CIDR, duplicates, conflicts, shadowing, expectations), `diff` (policy diff over the expanded corpus), `match`, `replay` (local log replay; synthetic fixtures only in the repo). CI runs build-reproducible, unit-tests, harness-check and policy-diff on every PR. Static simulation does not replace client tests, DNS leak tests or performance tests.

## Audit

`scripts/audit.py` aggregates a local Shadowrocket SQLite log without uploading anything; raw logs never enter the repository.
