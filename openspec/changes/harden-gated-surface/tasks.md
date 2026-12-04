## 1. Backend: gate Shodan fields

- [x] 1.1 In `src/web/routers/nodes.py`, split `_node_out_kwargs` into a public base plus gated Shodan kwargs (`open_ports`, `vulns`, `cpe`, `banner`, `os_info`, `isp`, `org`), applied only when the request carries a risk token; `tags`/`hostname` stay in the public base. `NodeOut` types become Optional as needed
- [x] 1.2 Apply the same split in the detail endpoint (`NodeDetailOut`)

## 2. Backend: gate reputation

- [x] 2.1 Gate `reputation` on `GET /api/v1/nodes/{id}` behind the risk token (unset otherwise)
- [x] 2.2 Add `blocklisted`, `blocklist`, `abuse_min`, `reported` to the gated-params check on `GET /api/v1/nodes` (401 without a risk token)

## 3. Backend: gate export

- [x] 3.1 In `src/web/routers/data.py`, require `is_risk_token` on `GET /api/v1/export` (401 with only `WEB_API_KEY` or no key); leave `POST /api/v1/import` unchanged

## 4. Regression tests

- [x] 4.1 Public vs token list/detail: Shodan fields absent without token, present with token; `tags`/`hostname` always present
- [x] 4.2 Reputation: detail omits `reputation` without token; the four reputation filters 401 without token and work with token (update the existing public-filter tests to token mode)
- [x] 4.3 Export: 401 without risk token (both no-key and WEB_API_KEY-only), 200 with token

## 5. Frontend + docs

- [x] 5.1 `NodeDetailDrawer`: render the open-ports card and the reputation card only when the fields are present (public mode hides both)
- [x] 5.2 Update the gated-fields contract in `docs/bitcoin-scanner.md` and `docs/API.md` (new gated fields, gated reputation filters, export requires risk token); note the breaking change in the PR body

## 6. Verification

- [ ] 6.1 Full backend suite + frontend lint/build/tests pass
- [ ] 6.2 After deploy (CT): anonymous `/nodes` lacks the Shodan fields and 401s the reputation filters; risk token returns everything; `/export` 401 without token and 200 with it
