# RulePilot architecture / V3.1 candidate

Status: local candidate built; public repository provides maintenance tools, not a production subscription yet.

## Ordering

1. Narrow explicit advertising and functional exceptions.
2. Precise Apple system routing.
3. Legacy compatibility exceptions and existing advertising/telemetry snapshot.
4. Mainland Steam download routing.
5. Supplemental advertising rules.
6. Explicit overseas services and diagnostics.
7. Domestic modules (Tencent/WeChat, gaming, ByteDance, JD, DNS, Apple regional and other services).
8. Overseas remote sets, maintained domestic domain source, archived domestic compatibility fallback.
9. IP-only rules with no-resolve where supported, GEOIP, FINAL.

The exact order is determined by regression tests, not the headings alone. Do not introduce wide matches for shared CDN/cloud hosting. The archived blackmatrix7 sets remain transitional dependencies; replacing them requires a separately reviewed coverage and licensing comparison. The new domain-only domestic source is a candidate, not a proof of client compatibility.

## Audit

Run locally with Python 3:
```sh
python scripts/audit.py /path/to/proxy.db
python -m unittest discover -s tests
```
The default output contains aggregate counts. The optional --show-hosts output is private. Exact duplicate rows are deduplicated; global routing modes are excluded from rule-mode statistics. FINAL counts indicate coverage candidates, not confirmed misrouting. The script does not read DNS packets, traffic byte counts or live client state, and does not mutate configuration. Node counts are inferred from identifiable labels only; full time segmentation and rule matching are not implemented here.

## Release gate

Keep raw logs, private overrides and third-party snapshots local. Public artifacts require source-level license review, secret scanning, explicit source inventory, tested rule precedence, client compile checks and Wi-Fi/cellular DNS testing. Static checks do not guarantee real connection success. Use versioned builds and retain the previous working config for rollback.
