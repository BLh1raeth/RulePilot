# RulePilot maintenance instructions

## Priorities
1. DNS privacy and security, domestic service availability, correct routing.
2. Clear, cohesive, complete rule architecture rather than accumulating domain entries.
3. Compatibility, resource use, maintainability, rollback.
Never treat rule count or FINAL rate alone as a success metric.

## Architecture
Organize source modules by purpose: general DNS/network settings; narrowly scoped business exceptions; ads/privacy; Apple, gaming/Steam, AI and other service-specific routing; general domestic/overseas domains; IP/GEOIP; final policy. Determine actual order by dependency and conflict tests. Preserve ad priority except documented functional exceptions. Prefer domain matches before IP rules requiring DNS. Do not blanket-route shared cloud/CDN domains without evidence.

## Log audit
Read SQLite locally, never commit real logs. Distinguish ROUTING global modes from rule matches. Segment by identifiable node and time; exclude global modes from misrouting statistics; report uncertainty. Deduplicate exact rows separately from raw counts. Do not equate records with bytes or successful connections. Unknown IPs and app-specific HTTPDNS require investigation, not automatic blocking. DNS leakage requires dedicated network testing.

## Rule changes
Keep observations in a candidate queue. Verify source and service ownership, exact matching, ordering, overlapping rules, and potential business impact. Prefer narrow changes; generalize only with evidence. Maintain common rules separately from private overrides. Review structure holistically before every release. Record rationale and regression cases.

## Upstream
Record URL, revision, license, provenance and maintenance status for each source. Verify availability, expected syntax and changes; reject unexpected or empty content. Do not depend on archived sources for ongoing updates. Do not redistribute third-party data before license review. Avoid remote scripts and HTTPS interception by default.

## Release gate
Run syntax checks, duplicate/conflict detection, local/remote overlap tests, representative routing regressions, secret scan, reproducible build and diff against the previous version. Use `python3 -m tools.harness check preview/RulePilot.conf` for offline first-match simulation (remote-set expansion included). Clearly distinguish static checks from Shadowrocket client tests, DNS leak checks and performance tests. Never claim untested functionality. Publish versioned artifacts and changelog with rollback instructions only after review. Automatic checks may propose changes; do not automatically modify users' active configurations.

## Public repository privacy
Never commit raw DB/logs, request URLs, tokens, UUIDs, node names/addresses, subscription links, MITM keys, certificates or personal network information. Only use synthetic test fixtures and sanitized generic domain cases. No telemetry or network uploads by the audit tool by default.
