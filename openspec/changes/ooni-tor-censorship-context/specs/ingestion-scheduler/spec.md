## ADDED Requirements

### Requirement: Weekly timer refreshes censorship context
The weekly geo/NVD timer SHALL also run `db-fetch-censorship` as its last step, refreshing OONI, Tor Metrics and the IODA flags. Each source SHALL be isolated: a failure of one SHALL NOT prevent the others. A failure of the step SHALL be logged, SHALL NOT mark the geo/NVD refresh as failed, and SHALL NOT prevent the preceding steps.

#### Scenario: OONI unavailable
- **WHEN** the weekly timer fires and api.ooni.org is unreachable
- **THEN** the GeoLite2 download, `enrich-geo`, the NVD refresh and the Tor Metrics fetch complete, the unit ends successfully, and the journal records the OONI failure

#### Scenario: Normal weekly run
- **WHEN** the weekly timer fires and every source answers
- **THEN** new weekly OONI rows, ASN rows and Tor Metrics rows exist for the current window
