# Changelog

## 2.0.0 — 2026-12-26
- Replaced dpkt dependency with bounded classic PCAP record decoding.
- Fixed timestamp collisions, broken filename checks, and nested conversation searches.
- Added IPv6, VLAN, raw IP and Linux cooked frame decoding.
- Added endpoint and sequence-aware TCP correlation; separated refused outcomes.
- Added distinct-port aggregation, FIN evidence, JSON/CSV/text CLI, packaging and CI.
- Preserved original capture fixtures and MIT attribution; replaced broken tests with unittest regression checks.
- Removed implicit config loading and legacy internal classes; retained five scan wrappers with documented count changes.
