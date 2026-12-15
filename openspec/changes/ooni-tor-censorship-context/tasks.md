## 1. Network event markers

- [ ] 1.1 `config/network_events.json` seeded with: the Tor DDoS (2026-10-29, onion, bnoc t/230), the I2P attack (2026-02-03, i2p, bnoc t/79), the Tor exit hijack (2026-10-02 to 05, onion, bnoc t/197) and the Tor address spike (2026-05-09 to 10, onion, bnoc t/131)
- [ ] 1.2 Loader with validation (network enum, `end >= start`, https URL, unique id), plus tests
- [ ] 1.3 `GET /api/v1/network-events?since=`, plus tests
- [ ] 1.4 `StackedAreaChart` `markers` prop (points and bands, edge indicator), building on PR #116, plus tests
- [ ] 1.5 Network-split card: markers and the event list with links; the error notice, plus tests

## 2. Storage

- [ ] 2.1 Models `ooni_tor_weekly`, `ooni_tor_asn_window` and `tor_metrics_daily`, with unique keys as in the design
- [ ] 2.2 Alembic migration; check upgrade and downgrade on SQLite and PostgreSQL
- [ ] 2.3 Repository: portable upserts, `latest_complete_weeks(n)`, ASN window and Tor Metrics reads

## 3. Source clients (`src/censorship/`)

- [ ] 3.1 OONI client against api.ooni.org: the weekly and ASN calls, an explicit UA, a timeout, one retry on 429 or 5xx honouring `Retry-After`
- [ ] 3.2 Pure OONI parsers with hygiene: ISO-2 upper case, drop `ZZ` and log the count, check the counter sum, reject negatives and unexpected shapes
- [ ] 3.3 Tor Metrics client and parser for `userstats-relay-country.csv`: the 3-day lag and range handling
- [ ] 3.4 IODA client: an events request for flagged countries only; store the boolean only
- [ ] 3.5 Tests with recorded fixtures for every client: happy path, malformed, 429 then OK, 5xx twice
- [ ] 3.6 Property-based tests for the OONI and Tor Metrics parsers: they never crash and accept only well-formed rows

## 4. Metric

- [ ] 4.1 Pure functions: the 4-week rate, the Wilson 95 % interval, `n_asns`, `top_asn_share`, coverage, the median baseline and the delta
- [ ] 4.2 Tests for every spec scenario: sufficient, single ASN, dominated, failures excluded, zero denominator, a thin sample excluded from the baseline

## 5. CLI and scheduling

- [ ] 5.1 `python -m src.db.cli db-fetch-censorship [--dry-run] [--source ooni|tor-metrics|ioda]`: sources isolated, non-zero exit if any source failed
- [ ] 5.2 Add `ExecStart=-…/python -m src.db.cli db-fetch-censorship` as the last line of `scripts/systemd/bitcoin-scanner-geoip.service`
- [ ] 5.3 Tests: a dry run writes nothing; an overlapping week upserts; one failing source does not stop the others

## 6. API

- [ ] 6.1 `src/web/routers/censorship.py`, `GET /api/v1/censorship/tor`, with the shape in the design: `ooni` and `nodes` sub-objects, the `context` flags, `sources` with licences, and baselines
- [ ] 6.2 Tests: the spec scenarios; no field combining OONI with node counts; the never-fetched case
- [ ] 6.3 Test that `/api/v1/stats/snapshots` contains no OONI-derived key, and that the endpoint needs no token

## 7. Dashboard

- [ ] 7.1 API types and fetcher in `frontend/lib`
- [ ] 7.2 `TorInterferenceCard`: the title, columns, both sort orders, de-emphasised insufficient rows, the "1 ASN" badge, context chips with the agreement count, the interpretation note with the baseline, and a footer with sources, licences and window
- [ ] 7.3 Vitest: sorting, insufficient rows, the badge, the chips, the note, attribution, the error state
- [ ] 7.4 Check light and dark themes and that nothing overflows sideways (the probe from #114)

## 8. Docs

- [ ] 8.1 `docs/data-policy.md`: rows for OONI (CC BY-NC-SA 4.0, adapted, no paywall, not in the bulk export), Tor Metrics (CC0) and IODA (flag and link only)
- [ ] 8.2 `docs/METHODOLOGY.md`: what a `tor` anomaly is (more than 50 % of 34 targets failed), the dead-bridge baseline, why intervals, ASNs and the baseline are shown, what "potential interference" means, and that the two country fields mean different things
- [ ] 8.3 `docs/ingestion.md` and `CLAUDE.md`: the new command, the env vars (`OONI_MIN_MEASUREMENTS`, `OONI_MIN_ASNS`, `CENSORSHIP_IODA_DELTA`), the endpoints and `config/network_events.json`
