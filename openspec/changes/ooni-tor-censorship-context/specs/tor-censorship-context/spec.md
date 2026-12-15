## ADDED Requirements

### Requirement: OONI Tor aggregates are fetched per country and week
The system SHALL fetch OONI aggregates from `https://api.ooni.org/api/v1/aggregation` for each configured Tor test (`tor`, `torsf`), sending two requests per test. One request SHALL use `axis_x=measurement_start_day`, `axis_y=probe_cc` and `time_grain=week` over the last 5 weeks. The other SHALL use `axis_x=probe_cc` and `axis_y=probe_asn` over the last 4 complete ISO weeks. Requests SHALL send an explicit User-Agent, use a timeout, and retry at most once on 429 or 5xx, honouring `Retry-After`. No request SHALL contain any node address.

#### Scenario: Weekly fetch
- **WHEN** `db-fetch-censorship` runs with defaults
- **THEN** exactly two OONI aggregation requests per configured test are issued, and the weekly and ASN rows are stored

#### Scenario: Malformed response
- **WHEN** a response lacks `result`, or an item lacks `probe_cc` or the counters
- **THEN** nothing is written for that test, and the command logs the error and exits non-zero

### Requirement: OONI rows are cleaned before storage
`probe_cc` SHALL be normalised to upper-case ISO-2. Rows with `ZZ` or an empty country SHALL be dropped, and the dropped measurement count SHALL be logged. A row whose `anomaly_count`, `confirmed_count`, `failure_count` and `ok_count` do not add up to `measurement_count`, or that has a negative counter, SHALL be rejected. Weekly rows SHALL be upserted on (`country_code`, `test_name`, `week_start`), and earlier weeks SHALL be kept.

#### Scenario: Overlapping week re-fetched
- **WHEN** a fetch returns a week that is already stored, with higher counters
- **THEN** the stored row is updated in place and no duplicate row is created

#### Scenario: Unknown country
- **WHEN** a result item has `probe_cc` = `ZZ`
- **THEN** it is not stored, and the run log reports its measurement count

### Requirement: Tor anomaly rate is served with uncertainty, baseline and coverage
For each country and test, the system SHALL compute `tor_anomaly_rate` over the last 4 complete weeks as Σanomaly / (Σmeasurement − Σfailure), together with a Wilson 95 % interval, `n_asns`, `top_asn_share` and `delta_vs_baseline`. The baseline SHALL be the median rate across countries with sufficient coverage for that test and window. Coverage SHALL be `insufficient` when Σmeasurement is below `OONI_MIN_MEASUREMENTS` (default 30), when `n_asns` is below `OONI_MIN_ASNS` (default 2), or when the denominator is 0. When coverage is `insufficient`, `rate`, `interval` and `delta_vs_baseline` SHALL be null and the raw counters SHALL still be returned. A `top_asn_share` above 0.8 SHALL set `dominated_by_one_asn`. The `tor` and `torsf` values SHALL be computed and served separately and SHALL never be summed.

#### Scenario: Sufficient coverage
- **WHEN** a country has 1,028 measurements, 457 anomalies, 0 failures and 5 ASNs, and the baseline is 0.05
- **THEN** its rate is about 0.4446, its interval contains the rate, its delta is about 0.3946, and its coverage is `sufficient`

#### Scenario: Single ASN
- **WHEN** a country has 200 measurements, all from one ASN
- **THEN** its coverage is `insufficient`

#### Scenario: Dominated by one ASN
- **WHEN** a country has 3 ASNs and one of them contributes 90 % of the measurements
- **THEN** its coverage is `sufficient` and `dominated_by_one_asn` is true

#### Scenario: Baseline ignores thin samples
- **WHEN** a country with 5 measurements and a 100 % anomaly rate is present
- **THEN** it does not affect the baseline

### Requirement: Context signals are shown separately, never combined
Per country, the system SHALL serve the following signals as separate context values:
- `tor_metrics_outside_range`: whether the latest Tor Metrics relay-user value is outside Tor's own expected `[lower, upper]` range. It SHALL be null when the country has no range or when the range's lower bound is 0.
- `ioda_outage`: a boolean, checked only for countries with sufficient OONI coverage and `delta_vs_baseline` above `CENSORSHIP_IODA_DELTA` (default 0.10), plus a link to IODA's country page. It SHALL be null when the country was not checked.

The system SHALL NOT store or serve IODA's figures, and SHALL NOT compute any combined score or index from OONI, Tor Metrics and IODA.

#### Scenario: Country outside Tor's detector
- **WHEN** Tor Metrics has no expected range for a country
- **THEN** `tor_metrics_outside_range` is null

#### Scenario: IODA only for flagged countries
- **WHEN** a country's `tor` delta is 0.02
- **THEN** no IODA request is made for it and `ioda_outage` is null

#### Scenario: No combined score
- **WHEN** a client reads `/api/v1/censorship/tor`
- **THEN** the response contains each signal separately and no field that aggregates them

### Requirement: Tor censorship endpoint keeps sources apart
`GET /api/v1/censorship/tor` SHALL be public and unauthenticated, and SHALL NOT be metered or gated behind any paid access mechanism. Each country entry SHALL contain an `ooni` sub-object and a `nodes` sub-object (our fresh clearnet count by MaxMind country). OONI-derived values and MaxMind-derived values SHALL NOT be combined in any computed field. The response SHALL include the window, `fetched_at`, the per-test baselines, and a `sources` list that names OONI with `license: "CC BY-NC-SA 4.0"` and a note that its values are adapted, Tor Metrics with `CC0`, and IODA as flag and link only.

#### Scenario: Country with nodes but no OONI data
- **WHEN** we have fresh clearnet nodes in a country that is absent from OONI
- **THEN** it is listed with `nodes.clearnet_fresh` set and `ooni.tor` set to null

#### Scenario: Never fetched
- **WHEN** no OONI rows exist
- **THEN** the endpoint returns 200 with null window fields and `countries` holding only node counts

### Requirement: OONI data licence is respected
OONI-derived values SHALL be attributed to "OONI (https://ooni.org)" under CC BY-NC-SA 4.0 and marked as adapted wherever they are shown or served. They SHALL NOT appear in `/api/v1/stats/snapshots` or in any paid or metered response. `docs/data-policy.md` SHALL list OONI, Tor Metrics and IODA, each with what is stored, what is published and the constraints.

#### Scenario: Bulk export
- **WHEN** a client downloads `/api/v1/stats/snapshots`
- **THEN** the payload contains no OONI-derived field

### Requirement: Dashboard card frames the metric as potential interference
`/trends` SHALL include a card titled "Tor reachability anomalies by country (potential interference)". Its rows SHALL be sorted by our clearnet node count by default, with a control to sort by `delta_vs_baseline`. Each row SHALL show the rate with its interval, the delta, the measurement count and the number of ASNs, the `torsf` value, and the context chips with a count of agreeing signals. Rows with insufficient coverage SHALL show "—" and be de-emphasised. Rows `dominated_by_one_asn` SHALL carry a badge. The card SHALL include a fixed interpretation note that states the baseline and that an anomaly is not confirmed blocking, and a footer with sources, licences and the window. The card SHALL NOT label any country as blocking Tor.

#### Scenario: Default view
- **WHEN** a user opens `/trends`
- **THEN** the card lists the countries with the most of our clearnet nodes first, each with rate ± interval, delta, n and ASNs

#### Scenario: Sort by delta
- **WHEN** the user selects sorting by delta
- **THEN** the countries with sufficient coverage are ordered by `delta_vs_baseline` in descending order, and the insufficient ones are listed last

#### Scenario: Endpoint unavailable
- **WHEN** `/api/v1/censorship/tor` fails
- **THEN** the card shows an error state and the rest of `/trends` renders
