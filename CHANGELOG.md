# Changelog


## V3.2.16 preview — 2026-12-29 (owner approved)
- Anti-audit queue item 3 (H1): retire archived `blackmatrix7/ios_rule_script` `China_Domain.list` (`DOMAIN-SET`, 3,689 entries) from module 16 and remove its `china-domain` pin from `src/remote-pins.json`. 3,251 entries (88.1%) were already covered with the same policy by `China-v2fly`, local modules 12–15, or `.cn` fallback; the remaining 438 net-effective entries mixed mainland services with overseas services, cross-border editions, shared CDNs/clouds, academic publishers, PT trackers, egress checks, and dead/typo domains.
- Salvaged 30 clear mainland services as local rules at the end of module 16, keeping the exact precedence the remote set had (5 gaming/video: `acfun.tv`, `acplay.net`, `dandanplay.com`, `g-cores.com`, `iyingdi.com`; 25 domestic services: `12306.com`, `alibabacloud.com`, `alicloud.com`, `cmechina.net`, `cz88.net`, `deepin.io`, `deepin.org`, `docschina.org`, `ecitic.net`, `eudic.net`, `flyert.com`, `frdic.com`, `godic.net`, `haoyisheng.com`, `hostbuf.com`, `lizhi.io`, `luckincdn.com`, `luckincoffee.com`, `meishij.net`, `mubu.com`, `tophub.today`, `travelsky.com`, `xinshipu.com`, `xitek.com`, `zhangle.com`).
- Dropped 408 net-effective entries (registered per-entry with category in `baseline/approved-changes.tsv`), including shared CDNs/clouds (`akadns.net`, `aaplimg.com`, `windows.net`, `bstatic.com`, `trellocdn.com`), overseas/cross-border services (`bilibili.tv`, `biliintl.com`, `iq.com`, `tiktokd.net`, `trip.com`, overseas ICBC/AlibabaCloud/Ctrip/JD/Tmall branches), overseas vendors (`microsoftonline.com`, `office.com`, `outlook.com`, `visualstudio.com`, `sony.com`, `xbox.com`), academic publishers (`ieee.org`, `nature.com`, `springer.com`, `sciencedirect.com`), PT trackers, egress checks (`whatismyip.com`, `ip.la`), dead/typo/piracy domains (`rj.m.taobao.co`, `origin-a.akamaihd.ne`, `mobike.com`, `startssl.com`), and 53 uncertain/low-confidence entries.
- DNS, IPv6, MITM, and other remote sets unchanged.

## V3.2.15 preview — 2026-12-28 (owner approved)
- Anti-audit queue item 2 (H3b): bump china-v2fly pin 19e4bdad (2026-12-03) -> 21e040e4 (2026-12-25), 6,847 -> 6,857 entries. Policy changes from the bump are registered in approved-changes.tsv after per-change review.

## V3.2.14 preview — 2026-12-28 (owner approved)
- Anti-audit queue item 1 (H3a+L1): explicit DIRECT for mainland services verified falling through to FINAL,PROXY — gaming wmpvp.com, 5ewin.com, b5csgo.com, keylol.com, uu898.com (module 13); services 123684.com, 123865.com, mastergo.com, js.design, stepfun.com, flomoapp.com, processon.com, guahao.com, mixue.com, chabaidao.com, chagee.com, leapmotor.com, ugreen.com, cubox.pro, modao.cc, cloudquickpass.com, jielong.com, img898.com, codebuddy.work (module 15).
- Remove Amap typo autonav.com (module 15); correct autonavi.com already DIRECT via China-v2fly.
- Skipped cross-border/uncertain futunn.com, xpeng.com, aito.auto (also FINAL,PROXY; decide by actual use).

## V3.2.13 preview — 2026-12-27 (owner approved)
- Add `DOMAIN-SUFFIX,5eplay.com,DIRECT` (module 13, next to C5GAME/IGXE/BUFF/YouPin). 5EPlay (mainland CS platform: portal, arena download, event data center, app API) previously had no explicit rule and fell through to FINAL,PROXY, with only the GEOIP,CN fallback in between — unreliable because its Alibaba Cloud CDN IPs geolocate outside CN. One suffix covers all subdomains.
- Stacked on PR #8 (V3.2.12 Apple Intelligence routing); merge after #8. Match servers (Windows client, IP/UDP) are out of scope for phone routing.

## V3.2.12 preview — 2026-12-23 (owner approved)
- Apple Intelligence / ChatGPT extension routing: Mandarin Siri and search hosts (`guzzoni.apple.com`, `smoot.apple.com`, `siri.apple.com`, `sequoia.apple.com`, `dejavu.apple.com`) are now explicit DIRECT (module 02); previously they fell through to FINAL,PROXY.
- PCC / extension relays (module 04): `apple-relay.{apple.com,cloudflare.com,fastly-edge.com}` widened from exact DOMAIN to DOMAIN-SUFFIX; added `apple-relay.mask.apple-dns.net`, `issuer.apple.com`, `ropes.apple.com`, `api-siri-prod.apple.com`, exact Clean Up host `ss-cleanup-proxy-prod.us-east-1m.app.apple.com`, and `apple-relay.akamaized.net`, all PROXY. `cp4.cloudflare.com` and `mask*.icloud.com` unchanged.
- OpenAI companion hosts (module 11): `openai-api.arkoselabs.com`, `oaistatsig.com`, `openai.com.cdn.cloudflare.net` PROXY.
- Plan B after on-device test (2026-12-23): ChatGPT extension reported "not available in this region" with the region probe direct, so `*.ls.apple.com` was removed from `skip-proxy`; `gspe1-ssl.ls.apple.com` now routes PROXY (module 04) while other `ls.apple.com` hosts stay explicit DIRECT. Trade-off: mainland Apple Maps may switch layers; revert this commit if unacceptable. DNS, IPv6, MITM unchanged; `test_v33.py` invariant updated for this single reviewed skip-proxy change.

## V3.2.11 preview — 2026-12-11 (owner approved)
- Add exact DIRECT for the Apple Podcasts hosts `amp-api.podcasts.apple.com` and `podcasts.itunes.apple.com` (module 01a, next to the existing Apple exceptions). Both previously fell through to FINAL,PROXY.
- Episode audio hosted by third-party publishers (for example overseas CDNs, or Chinese podcast hosts served from overseas CDNs) is unchanged and keeps its existing routing.
- DNS, IPv6, MITM and the preview update-url are unchanged.


## V3.2.10 preview — 2026-12-05
- Add REJECT for Pangle/穿山甲 suffixes `pangolin-sdk-toutiao.com` and `pangolin-sdk-toutiao1.com`, and an exact REJECT for `analytics.oceanengine.com`. Leave `oceanengine.com` itself unchanged.
- Add REJECT for Menta and QuMeng (趣盟) ad SDK suffixes `mentamob.com` and `yunxish.com`, plus an exact REJECT for `bj-td-menta-01-callback.advlion.com`. Leave `advlion.com` itself unchanged.
- Add DIRECT for `ecombdpage.com` (companion of existing ecombdapi/ecombdimg DIRECT).
- Add exact DIRECT for `p54-buy.itunes.apple.com`, `hls.itunes.apple.com` and `ts.itunes.apple.com`.
- Add DIRECT suffixes for Getui-owned push domains `getui.com`, `getui.net`, `gepush.com` and `igexin.com`, ahead of AdvertisingLite. Owner chose compatibility for push delivery.
- DNS, IPv6, MITM and the preview update-url are unchanged.



## V3.3 follow-up (license + remote pins, unreleased)
- Add a CC BY-SA 4.0 `LICENSE` and record Johnshall attribution. Third-party remote lists keep their original licenses and are referenced by SHA-pinned URLs, not vendored.
- Pin blackmatrix7 (archived) and poohyeban China-v2fly remote-set URLs to a content-verified commit SHA. Policy vs live unpinned lists at pin time: 0 changes. Preview/canary bytes change only in those URLs.
- Add `src/remote-pins.json` and `scripts/bump_remote_pins.py` so the weekly routine can check and bump China-v2fly (`--check` / `--bump`), rebuild, and run a harness policy diff. DNS, IPv6 and MITM are unchanged.



## V3.3 (unreleased, PR #1-#3)
- Source of truth moved to `src/`; `scripts/build.py` regenerates `preview/RulePilot.conf` byte-identically (sha256 256dce32...).
- Frozen baseline `baseline/v3.2.9` with remote-set manifest; harness `diff` / `replay`; GitHub Actions gate; main branch protection.
- `src/exceptions.tsv` for modules 00-06 with evidence; expectations generated from it (306 checks).
- Canary channel `canary/RulePilot.conf` (own update-url on the `canary` branch): normalized module order and the ad snapshot replaced by the pinned, reviewed `rulesets/ads.list` (tag `ads-ruleset-v1`). Policy diff vs preview and vs baseline: 0 changes.
- Preview content, DNS, IPv6 and MITM unchanged.

## V3.2.9 preview — 2026-12-04
- Correct two items misapplied in V3.2.8: the review answers referred to the chat decision list, not section 10 of the audit report.
- Add exact `DOMAIN,beacons2.gvt2.com,REJECT` and `DOMAIN,beacons3.gvt2.com,REJECT` next to the existing beacons rules. Do not restore a broad `gvt2.com` suffix.
- Remove the `DOMAIN-SUFFIX,yccdn.com,DIRECT` override so `yccdn.com` again matches AdvertisingLite REJECT. Wait for reported hostnames before any further change.
- Keep Lufax exact DIRECT, `fengkongcloud.com` suffix DIRECT, and `log.zijieapi.com` DIRECT. DNS, IPv6, MITM and update-url are unchanged.

## V3.2.8 preview — 2026-12-04
- Add exact `DOMAIN,an.facebook.com,REJECT` (Meta Audience Network). Keep `ads.facebook.com` on PROXY: it redirects to Meta for Business, not pure ad serving.
- Add exact REJECT for `ads3-normal`, `ads3-normal-hl`, `ads5-normal`, `ads5-normal-hl` `.zijieapi.com` (v2fly fqnovel `@ads`), previously DIRECT via China-v2fly. `zijieapi.com` itself is unchanged. Leave `log.zijieapi.com` DIRECT.
- Remove broad `DOMAIN-SUFFIX,gvt2.com,REJECT`; keep `beacons.gvt2.com` and `beacons.gcp.gvt2.com` REJECT. Leave `beacons2.gvt2.com` and `beacons3.gvt2.com` on PROXY (user chose not to block).
- Accept exact DIRECT for `lufax.com` and `www.lufax.com`. Add `DOMAIN-SUFFIX,fengkongcloud.com,DIRECT` (Shumei SDK; compatibility) and `DOMAIN-SUFFIX,yccdn.com,DIRECT` (Yiche CDN; user asked to unblock) ahead of AdvertisingLite. No local lines had been blocking either suffix.
- Remove 64 local rules (24 exact duplicates, 40 covered by an earlier same-policy local rule). Over 174,061 synthetic hosts, removal changed no first-match result. Decision-round replay over 174,092 hosts changed only the intended fengkongcloud and yccdn hosts.
- No change to DNS, IPv6, MITM, Steam, aliyuncs, remote dependencies or update URL (still points at main). Rules+refs 55,848 → 55,792. Audit: `docs/audit/v3.2.8.md`. Static simulation only; client retest pending.

## Tooling — 2026-12-04
- Add `tools/harness`, an offline first-match simulator and static checker for the Shadowrocket configuration (remote-set expansion, CIDR host-bit checks, duplicate and shadowing detection, representative domain expectations). Cache is gitignored. Does not replace client, DNS-leak or compile tests.

## V3.2.7 preview — 2026-12-04
- Restore first-match REJECT for 24 ad/telemetry hosts that were shadowed by earlier broad PROXY suffixes in the overseas compatibility layer (`amazon.com`, `amazon.de`, `yahoo.com`, `bing.com`, `linkedin.com`, `mozilla.org`, `go.com`, `disneyplus.com`, `a2z.com`) and by Apple DIRECT suffixes (`mzstatic.com`, `apple.com.cn`). Add exact `DOMAIN-SUFFIX` REJECT entries in the early targeted advertising section; leave the original Johnshall snapshot lines unchanged.
- Remove three invalid `IP-CIDR` entries with host bits set (`117.139.18.141/22`, `123.125.117.0/22`, `183.221.247.189/22`) that duplicated the correctly written networks on the preceding lines.
- Preserve DNS, IPv6, MITM, remote dependencies and fixed update URL. No raw logs or private connection data published.
- 24 restored first-match REJECT checks and representative local-domain regression comparisons passed; 55,848 rules/references, zero conflicting exact keys (24 intentional snapshot duplicates of the restored hosts). Remote contents not expanded; no stable promotion.

## V3.2.6 preview — 2026-12-04
- Add exact DIRECT candidates for `youpin.img898.com`, `workbuddy-space-static.codebuddy.work`, and `electric-shop.yaoguo.com` in the early compatibility layer, based on repeated proxy fallback or mixed routing in two local SQLite logs. Runtime performance and service compatibility remain unverified.
- Preserve all prior rules, including Huya ad/P2P filters and Jielong exceptions, DNS, IPv6, MITM, remote dependencies and fixed update URL. No raw logs or private connection data published.
- Three new first-match checks and 23 representative local/first-opaque-boundary regression comparisons passed; 55,827 rules/references, zero duplicate exact keys. Remote contents not expanded; no stable promotion.

## V3.2.5 preview — 2026-12-03
- Add exact DIRECT routes for `api.jielong.com`, `resoure-cos.jielong.com`, and `jielong-file-cos.jielong.com` after observed split routing and reported image upload timeout. Client upload retest pending; causality not yet confirmed.
- Keep all ad rules, DNS, IPv6, MITM, remote references and update URL unchanged. Three new first-match checks and 20 representative local/first-opaque-boundary regression comparisons passed; remote contents not expanded.

## V3.2.4 preview — 2026-12-03
- Add an exact DIRECT exception for Alibaba CDN HTTPDNS (`umc.danuoyi.alicdn.com`) before advertising filters, based on repeated rejection bursts and the [Alibaba developer documentation](https://developer.alibaba.com/docs/doc.htm?articleId=108676&docType=1&treeId=780). App-managed DNS may bypass configured resolver policy; runtime and privacy impact remain pending.
- Add seven exact Apple compatibility routes for authentication-related, store, certificate, associated-domain and update services. Preserve existing region-sensitive Apple routes and Private Relay.
- Add three explicit PROXY routes for observed Meta hosts after the ad filters. No broad suffix overrides or changes to DNS, IPv6, prior compatibility rules, remote dependencies or fixed update URL.
- Validate 11 new local domain matches, 20 representative unchanged local matches, zero duplicate exact keys and full configuration readback. Remote-set expansion and runtime testing remain pending. No stable promotion.

## V3.2.3 preview — 2026-12-01
- Add 15 exact DIRECT routes for Apple Account authentication, observed App Store transaction/download/update endpoints and device validation, informed by the latest local log and [Apple enterprise network documentation](https://support.apple.com/en-us/101555).
- Test consistent local egress for account switching; preserve existing region-sensitive media, Private Relay, iCloud, DNS, IPv6 and prior compatibility rules. Avoid broad Apple suffix overrides.
- Local first-match tests passed for 15 new routes; 15 existing representative rule outcomes unchanged. Full config readback verified, no duplicate exact keys. External rule-set evaluation and actual account switching remain pending.

## V3.2.2 preview — 2026-12-01
- Add an exact DIRECT exception for `dig.bdurl.net` in the early essential-service compatibility layer to test ByteDance HTTPDNS compatibility. This precedes external ad filters; application DNS behavior and privacy impact remain to be tested.
- Add an exact DIRECT route for `lf3-effectcdn-tos.byteeffecttos.com` in targeted business compatibility to avoid unnecessary proxy routing for effect resources. Do not broaden either exception to a parent domain.
- Preserve V3.2.1 NetEase fixes and all other rules, DNS, IPv6, remote references and fixed update URL. Local first-match tests passed for all four exceptions; complete config readback verified. Runtime improvement and remote-set audit remain pending.

## V3.2.1 preview — 2026-12-01
- Add an early essential-service compatibility section with exact DIRECT exceptions for `ac.dun.163yun.com` and `wanproxy.127.net` ahead of local and external advertising rules.
- Target a reported NetEase Cloud Music startup slowdown associated with repeated rejected requests; causal link and runtime improvement remain unverified. The rest of the rules, DNS, IPv6, remote references and update URL are unchanged.
- Verify two exact first-match exceptions and full repository readback. No stable release promotion; retain previous local configuration for rollback.

## V3.2 preview — 2026-12-01
- Publish fixed remote configuration at `preview/RulePilot.conf`, with self-referencing update-url. Stable channel remains unpublished.
- Separate Apple certificates/update/time, store direct candidates, mainland iCloud and region-sensitive relay endpoints. Remove legacy bag.itunes.apple.com forced proxy; gateway and relay stay proxy candidates.
- Explicitly reject Google app attribution/analytics endpoints; retain legacy ad/telemetry baseline. Full optional telemetry profiles remain pending.
- Route exit diagnostics explicitly, add Huya, developer and gaming services, preserve Steam mainland rules before overseas Steam routing.
- Refresh the public baseline from Johnshall/Moshel source blob b794570d3cebcbd2a1edf605c637065c0d729f92, licensed CC BY-SA 4.0. This is not an exact copy of the previous private snapshot. Omit personal cloud-host exception and all logs, credentials, and certificates.
- Preserve V3.1 DNS parameters and disabled MITM. Remote sets remain external; archived sets are compatibility dependencies.
- Published file verified by repository readback: 55,791 rules/references, zero duplicate exact rule keys, 28/28 local domain match checks. These do not emulate remote rules, client DNS, or runtime behavior.
- Rollback: retain the prior local V3.1 file. First import the preview URL once, then use config update. Do not auto-promote preview to stable.


## V3.1 candidate — 2026-11-30
- Group domestic service rules by ecosystem and separate precise system exceptions.
- Add reviewed candidate routes for WeChat resources, Apple services, gaming platforms, and domestic static resources.
- Add a maintained domain-only China source; retain archived sources as transitional fallback.
- Preserve the existing DNS architecture while testing routing changes.
- Introduce offline SQLite audit, migration builder and local-domain regression validator.
- Keep private overrides and third-party rule snapshots outside this repository.

Status: candidate, not a public production release. Runtime compilation, remote-rule precedence, DNS leak tests, performance, and source-license review remain open. The migration script requires the original local V3 configuration and is not a general-purpose configuration parser.
