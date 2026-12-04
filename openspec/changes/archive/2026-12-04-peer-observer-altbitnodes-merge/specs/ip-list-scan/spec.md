## ADDED Requirements

### Requirement: Dump lists every lookup
The `--ips` JSON dump SHALL include a `lookups` list with every address the run looked up, whether it was found in Shodan or not, so the importer can stamp `shodan_checked_at`. Addresses not reached because of `--max-ips` or an aborted run SHALL NOT be listed.

#### Scenario: Miss listed
- **WHEN** a run looks up `1.1.1.1` (found) and `2.2.2.2` (not in Shodan)
- **THEN** `lookups` SHALL contain both, and the matches SHALL contain only `1.1.1.1`
