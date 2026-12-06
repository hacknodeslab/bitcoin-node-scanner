# series-dashboard Specification

## Purpose

The public /trends view of the Next.js dashboard: hand-rolled SVG charts over the aggregated daily series (network split, version adoption, exposure, concentration, churn, per-CVE time-to-patch), with per-card states, attribution and accessibility. Every rendered series is an aggregate — the view consumes no gated or per-node data.

## Requirements

### Requirement: Trends view with series charts

The dashboard SHALL have a `/trends` view, reachable from the TopNav, rendering charts of the public aggregated series: network split (stacked area of `net_*`), Core version adoption (lines of the top-N of `version_dist` with the rest grouped into "other"), reachable vs total, % vulnerable and verified RPC, daily churn (bars), ASN and country concentration, and selectable per-CVE exposure. The charts SHALL be hand-rolled SVG components using the design tokens (CSS custom properties), so they switch correctly between dark and light themes with no extra logic. Each chart SHALL have a descriptive `aria-label` or an alternative table with the same data (accessibility). Days without a snapshot SHALL appear as gaps in the line, without interpolation. Every rendered series SHALL be an aggregate: the view consumes no gated endpoint or per-node data.

#### Scenario: Rendering with history
- **WHEN** a visitor opens `/trends` and snapshots exist
- **THEN** they see the charts populated with the public series, with no API key required

#### Scenario: Not enough history
- **WHEN** a metric has 0 or 1 points in the range
- **THEN** its card shows an explicit empty state (with the history start date, 2026-12-05) instead of a broken chart

#### Scenario: Days without a snapshot
- **WHEN** a series has days without a row in the displayed range
- **THEN** the line breaks on those days (a visible gap), with no interpolation

#### Scenario: Theme switch
- **WHEN** the user switches between dark and light theme with `/trends` open
- **THEN** the charts adopt the active palette without reloading the page

#### Scenario: Accessibility
- **WHEN** a screen reader walks a chart card
- **THEN** it finds a descriptive `aria-label` or an alternative table with the series points

### Requirement: CVE exposure card with disclosure marker

The exposure card SHALL let the user pick a CVE from the catalog and show its `affected_pct` series with a vertical marker at the `published` date labelled **"disclosure"** (not "fix": Core discloses issues after shipping the patch, and the curve measured from disclosure understates real adoption). Each point's tooltip SHALL show the days elapsed since disclosure. The card SHALL state that history starts 2026-12-05 and that curves are only representative for advisories published after that date.

#### Scenario: Marker and tooltip
- **WHEN** the user picks a CVE with an advisory and hovers a point in the series
- **THEN** they see the "disclosure" marker at `published` and, in the tooltip, the days elapsed since that date

### Requirement: Visible attribution on the cards

Cards showing geographic data (ASN/country) SHALL include the MaxMind GeoLite2 credit, and those showing version distribution SHALL credit bitnod.es and the peer sources, taking the text from the API response's `attribution` field.

#### Scenario: Geographic attribution
- **WHEN** the country concentration card is rendered
- **THEN** the MaxMind GeoLite2 attribution appears at the card's footer

### Requirement: View data consistency

Each card's data SHALL be fetched from the public series endpoints (`/api/v1/stats/series`, `/api/v1/stats/series/maps`, `/api/v1/stats/series/cve-exposure`) via SWR, with a loading state per card and without blocking the rest of the view if one series fails.

#### Scenario: Partial failure
- **WHEN** one series request fails or returns an error
- **THEN** that card shows an error state and the others load normally
