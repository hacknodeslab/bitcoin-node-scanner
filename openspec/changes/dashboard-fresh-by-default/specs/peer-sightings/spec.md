## MODIFIED Requirements

### Requirement: Shodan candidate selection
The Shodan candidate list SHALL be ordered so that addresses with no `shodan_checked_at` come first, then those with the oldest `shodan_checked_at`. Addresses checked within `SHODAN_RECHECK_DAYS` (default 7) SHALL be left out. Example IPs SHALL be left out. After the fresh peer candidates, the list SHALL add clearnet nodes already known from Shodan (they carry a banner) whose `shodan_checked_at` is NULL or older than `min(SHODAN_RECHECK_DAYS, STALE_THRESHOLD_DAYS − 1)` days (minimum 1), never-checked IPs first, listing every known port of each IP, excluding IPs already in the peer candidates and overlay networks. The one-day margin ensures a daily run looks a node up before its scan freshness expires.

#### Scenario: Recently checked address skipped
- **WHEN** a fresh clearnet address has `shodan_checked_at` two days ago
- **THEN** it SHALL NOT appear in `shodan-candidates.txt`

#### Scenario: Shodan-only node re-checked
- **WHEN** a node with a Shodan banner on port 8332 was last looked up 10 days ago and no peer source sighted it
- **THEN** it SHALL appear in `shodan-candidates.txt` after every peer candidate

#### Scenario: Re-checked before it goes stale
- **WHEN** a Shodan-only node was scanned and looked up 6 days and 1 hour ago, with both windows at their defaults
- **THEN** it SHALL be in today's candidates

#### Scenario: Every known port kept
- **WHEN** a due IP has banners on ports 18444 and 18445
- **THEN** the candidates SHALL list both, so the scanner keeps both services

#### Scenario: Node without Shodan data not re-checked
- **WHEN** a clearnet node has no banner (it came only from sightings) and no fresh sighting
- **THEN** it SHALL NOT appear in `shodan-candidates.txt`
