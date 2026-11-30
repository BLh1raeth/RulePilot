# Changelog

## V3.1 candidate — 2026-11-30
- Group domestic service rules by ecosystem and separate precise system exceptions.
- Add reviewed candidate routes for WeChat resources, Apple services, gaming platforms, and domestic static resources.
- Add a maintained domain-only China source; retain archived sources as transitional fallback.
- Preserve the existing DNS architecture while testing routing changes.
- Introduce offline SQLite audit, migration builder and local-domain regression validator.
- Keep private overrides and third-party rule snapshots outside this repository.

Status: candidate, not a public production release. Runtime compilation, remote-rule precedence, DNS leak tests, performance, and source-license review remain open. The migration script requires the original local V3 configuration and is not a general-purpose configuration parser.
