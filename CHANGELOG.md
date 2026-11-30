# Changelog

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
