## ADDED Requirements

### Requirement: abuse.ch feeds as blocklist sources
The enrichment pipeline SHALL support abuse.ch feeds — Feodo Tracker and ThreatFox, plus URLhaus only if an IP-compatible export exists — as additional blocklist sources with the same refresh/cache mechanics as existing blocklists. Hits SHALL land in `ip_reputation.blocklists_json` so downstream consumers (flags, scoring) pick them up without special casing.

#### Scenario: Feed refresh
- **WHEN** a configured abuse.ch feed refreshes
- **THEN** its entries are cached and respected on subsequent enrichment runs like any other blocklist

#### Scenario: Feed hit surfaces as blocklist membership
- **WHEN** an enriched IP appears in a refreshed abuse.ch feed
- **THEN** the IP's `blocklists_json` contains that feed's identifier

#### Scenario: URLhaus not IP-compatible
- **WHEN** no IP-shaped export exists for URLhaus at implementation time
- **THEN** URLhaus is dropped and the decision is recorded in the docs
