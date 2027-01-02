# nostr-relay-list-fetch Specification

## Purpose

Provides the automated source of `data/relays.txt` for the Nostr CDN-recon pipeline: a daily fetch of the online relay list from the nostr.watch API v2 with validation, deduplication, bounded response size, and an atomic write that can never leave a partial list behind. A failed fetch must never destroy the previous list, so the pipeline can always degrade to yesterday's data.

## Requirements

### Requirement: Online relay list fetch from nostr.watch API v2

The system SHALL fetch the current online relay list from the nostr.watch API v2 (`POST /relays/online`) and persist it as `data/relays.txt`, one relay URL per line, deduplicated. The fetch SHALL use only the Python standard library (no new dependencies), SHALL read the response with a hard size cap (10 MB), and SHALL honor the `INPUT_DIR` confinement used by every other scanner input list. Documented API error statuses (including 402 payment required and 429 rate limited) SHALL be treated like any other fetch failure.

#### Scenario: Successful fetch rewrites the list

- **WHEN** the API returns a 200 response with a non-empty `relays` array
- **THEN** the system writes the deduplicated URLs to `data/relays.txt` and reports the relay count

#### Scenario: Deduplication across URL variants

- **WHEN** the API payload contains the same relay URL more than once
- **THEN** the written list contains that URL exactly once

#### Scenario: API unreachable or returns an error status

- **WHEN** the API call fails with a network error, timeout, or non-200 status (including 402 or 429)
- **THEN** the fetch raises an error, the previous `data/relays.txt` is left byte-identical, and no scan/import of an empty list occurs

#### Scenario: Response exceeds the size cap

- **WHEN** the API response body is larger than the 10 MB cap
- **THEN** the fetch raises an error before parsing and the previous list is untouched

### Requirement: List write is atomic and validated

The system SHALL validate the API payload before writing — top-level object with a non-empty `relays` array of non-empty strings; the validation SHALL NOT require any particular URL scheme, since the scanner's normalization already accepts mixed forms — and SHALL write the list atomically (temporary file inside `INPUT_DIR` followed by rename), so a truncated or garbage response can never leave a partial `data/relays.txt` behind.

#### Scenario: Garbage payload is rejected

- **WHEN** the API returns 200 with a body that is not a JSON object with a non-empty `relays` array of non-empty strings
- **THEN** the fetch raises an error and the existing list file is untouched

#### Scenario: Non-wss URLs are accepted

- **WHEN** the `relays` array contains URLs with schemes other than `wss://` (for example `ws://`)
- **THEN** the fetch accepts them and leaves normalization to the scanner

#### Scenario: Partial write cannot occur

- **WHEN** the process is interrupted while writing the new list
- **THEN** `data/relays.txt` contains either the complete previous list or the complete new list, never a mixture
