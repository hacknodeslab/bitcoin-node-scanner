## ADDED Requirements

### Requirement: Endpoint de series de mapas agregados

`GET /api/v1/stats/series/maps?name=<map>&days=<n>` SHALL devolver series temporales de los mapas agregados de `payload_json`: `version_dist`, `version_dist_by_net`, `asn_top10` y `country_top10`. Respuesta 200: `{name, days, points: [{date, values: {key: count}}]}` ordenada por fecha ascendente, omitiendo días sin fila o sin la clave solicitada. `days` por defecto 90, máximo 365. Un `name` desconocido SHALL devolver 400 con la lista de mapas disponibles. El endpoint SHALL ser público (sin `X-API-Key` ni token de riesgo): son distribuciones agregadas sin datos por nodo.

#### Scenario: Serie de un mapa válido
- **WHEN** se solicita `name=version_dist&days=30`
- **THEN** se devuelven hasta 30 puntos `{date, values}` ordenados por fecha

#### Scenario: Mapa desconocido
- **WHEN** se solicita `name=foo`
- **THEN** se responde 400 con el listado de mapas disponibles

#### Scenario: Días sin la clave se omiten
- **WHEN** el rango incluye días anteriores a la introducción de `version_dist_by_net` y se pide ese mapa
- **THEN** esos días no aparecen en `points`

#### Scenario: Acceso anónimo
- **WHEN** un cliente sin `X-API-Key` solicita el endpoint
- **THEN** recibe la serie completa

### Requirement: Endpoint de exposición por CVE

`GET /api/v1/stats/series/cve-exposure?cve=<id>&days=<n>&network=<net>` SHALL devolver `{cve, published, source, advisory_url, affected_ranges, points: [{date, affected_pct, reachable_core}]}`, derivado por día según la capacidad `aggregated-time-series`. `published`, `source` y `advisory_url` SHALL venir de `cve_entries`. `network` es opcional (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`); sin él, la serie es global. Un `cve` ausente del catálogo SHALL devolver 404. El endpoint SHALL ser público: porcentajes agregados sin datos por nodo.

#### Scenario: Serie de exposición con advisory
- **WHEN** se solicita un CVE con `source=bitcoincore` o `both`
- **THEN** la respuesta incluye `published` y `advisory_url`, y cada punto tiene `affected_pct` y el denominador `reachable_core` de ese día

#### Scenario: CVE desconocido
- **WHEN** se solicita `cve=CVE-0000-00000`
- **THEN** se responde 404

#### Scenario: Filtro por red
- **WHEN** se solicita `network=onion`
- **THEN** los puntos se derivan de `version_dist_by_net` y se omiten los días sin desglose

### Requirement: Export bulk de snapshots tras risk token

`GET /api/v1/stats/snapshots?from=YYYY-MM-DD&to=YYYY-MM-DD` SHALL devolver `{snapshots: [{date, ...todos_los_contadores, payload}]}` con `payload_json` parseado a objeto, ordenado por fecha ascendente. Rango por defecto: últimos 90 días; máximo 365 días por petición. El endpoint SHALL requerir un risk token válido (`RISK_ACCESS_TOKENS`, mismo gate que los campos per-IP): sin token válido responde 401. El contenido SHALL seguir siendo exclusivamente agregados — ninguna dirección ni identificador por nodo.

#### Scenario: Con risk token
- **WHEN** un cliente con risk token válido solicita el rango por defecto
- **THEN** recibe las filas completas de los últimos 90 días con el payload parseado

#### Scenario: Sin risk token
- **WHEN** un cliente sin token, o con una `X-API-Key` que no es risk token, solicita el endpoint
- **THEN** recibe 401

#### Scenario: Cap de rango
- **WHEN** se solicita un rango de más de 365 días
- **THEN** se responde 422 (o se trunca a 365 documentado en la respuesta)
