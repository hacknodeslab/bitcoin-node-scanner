## ADDED Requirements

### Requirement: Overlay networks are never enriched
Candidate selection for every IP-reputation source and for MaxMind geo enrichment SHALL consider only nodes with network `ipv4` or `ipv6`. Onion, I2P and CJDNS addresses SHALL never be sent to an external service or matched against blocklists.

#### Scenario: Onion node skipped
- **WHEN** `db-enrich-ips` runs and the highest-risk node is an onion address
- **THEN** it SHALL NOT be selected, and no request SHALL contain its address

#### Scenario: CJDNS skipped by geo
- **WHEN** `enrich-geo` runs over a node with network `cjdns`
- **THEN** no geo lookup SHALL be made for it
