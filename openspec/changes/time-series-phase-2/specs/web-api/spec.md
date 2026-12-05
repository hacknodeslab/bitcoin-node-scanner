## ADDED Requirements

### Requirement: Endpoint de series de mapas agregados

`GET /api/v1/stats/series/maps?name=<map>&days=<n>&network=<net>` SHALL devolver series temporales de los mapas agregados de `payload_json`: `version_dist`, `asn_top10` y `country_top10`. Respuesta 200: `{name, days, attribution, points: [{date, values: {key: count}}]}` ordenada por fecha ascendente, omitiendo días sin fila o sin la clave solicitada. Para los mapas de concentración (`asn_top10`, `country_top10`) SHALL omitirse además cualquier día cuyo payload no tenga la clave `concentration_base: "reachable"` (esos días se calcularon con la base antigua, sobre todos los nodos). `days` por defecto 90; valores fuera de 1–365 SHALL devolver 422. Un `name` desconocido SHALL devolver 400 con la lista de mapas disponibles. El parámetro `network` (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`, o el alias `clearnet` = ipv4 + ipv6) SHALL ser válido solo con `name=version_dist` y entonces sirve el desglose de `version_dist_by_net` con el mismo esquema de respuesta; `network` con otro mapa SHALL devolver 400, y un `network` inválido SHALL devolver 422. El campo `attribution` SHALL listar los créditos obligatorios del mapa con la fórmula de la política: MaxMind GeoLite2 para `asn_top10`/`country_top10`; "bitnod.es (ayeowch/bitnodes crawler)" y las peer sources para `version_dist`. El endpoint SHALL ser público (sin `X-API-Key` ni token de riesgo): son distribuciones agregadas sin datos por nodo.

#### Scenario: Serie de un mapa válido
- **WHEN** se solicita `name=version_dist&days=30`
- **THEN** se devuelven hasta 30 puntos `{date, values}` ordenados por fecha

#### Scenario: Mapa desconocido
- **WHEN** se solicita `name=foo`
- **THEN** se responde 400 con el listado de mapas disponibles

#### Scenario: Días sin la clave se omiten
- **WHEN** el rango incluye días anteriores a la introducción de `version_dist_by_net` y se pide `name=version_dist&network=onion`
- **THEN** esos días no aparecen en `points`

#### Scenario: Días con la base antigua de concentración se omiten
- **WHEN** se solicita `name=asn_top10` y el rango incluye días sin `concentration_base: "reachable"` en el payload
- **THEN** esos días no aparecen en `points`

#### Scenario: Validación de parámetros
- **WHEN** se solicita `days=0`, `days=366`, un `network` inválido, o `network` con `name=asn_top10`
- **THEN** se responde 422 (los dos primeros y el tercero) o 400 (el cuarto), sin datos

#### Scenario: Atribución en la respuesta
- **WHEN** se solicita `name=country_top10`
- **THEN** la respuesta incluye `attribution` con el crédito a MaxMind GeoLite2

#### Scenario: Acceso anónimo
- **WHEN** un cliente sin `X-API-Key` solicita el endpoint
- **THEN** recibe la serie completa

### Requirement: Endpoint de exposición por CVE

`GET /api/v1/stats/series/cve-exposure?cve=<id>&days=<n>&network=<net>` SHALL devolver `{cve, published, source, advisory_url, affected_ranges, matchable, catalog_version, points: [{date, affected_pct, reachable_core}]}`, derivado por día según la capacidad `aggregated-time-series`; cuando `matchable` es `false`, `points` SHALL ser `[]`. `published`, `source` y `advisory_url` SHALL venir de `cve_entries`, y `catalog_version` SHALL ser `max(cve_entries.fetched_at)`, para que el consumidor sepa con qué catálogo se calculó la historia. El id del CVE SHALL normalizarse a mayúsculas antes de buscar. Por defecto SHALL servirse solo CVEs con `source` en (`bitcoincore`, `both`); un CVE solo-NVD SHALL devolver 404 salvo que se pase `include_nvd_only=true`, en cuyo caso la respuesta incluye un campo `warning` sobre la fiabilidad de los rangos NVD. `network` es opcional (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`, o el alias `clearnet`); sin él, la serie es global; un `network` inválido SHALL devolver 422. `days` por defecto 90; fuera de 1–365 SHALL devolver 422. El endpoint SHALL ser público: porcentajes agregados sin datos por nodo.

#### Scenario: Serie de exposición con advisory
- **WHEN** se solicita un CVE con `source=bitcoincore` o `both`
- **THEN** la respuesta incluye `published`, `advisory_url` y `catalog_version`, y cada punto tiene `affected_pct` y el denominador `reachable_core` de ese día

#### Scenario: CVE desconocido o id en minúsculas
- **WHEN** se solicita `cve=CVE-0000-00000`, o `cve=cve-2025-62861`
- **THEN** el primero responde 404 y el segundo se normaliza y responde como `CVE-2025-62861`

#### Scenario: CVE solo-NVD
- **WHEN** se solicita un CVE con `source=nvd` sin `include_nvd_only`, y luego con `include_nvd_only=true`
- **THEN** la primera petición responde 404 y la segunda 200 con el campo `warning` presente

#### Scenario: CVE sin rangos utilizables
- **WHEN** el CVE existe pero sus `affected_versions` están vacíos o no se pueden parsear
- **THEN** la respuesta es 200 con `matchable: false`, `affected_ranges: []` y `points: []`

#### Scenario: Filtro por red y alias clearnet
- **WHEN** se solicita `network=onion`, o `network=clearnet`
- **THEN** la primera deriva de `version_dist_by_net.onion` omitiendo días sin desglose, y la segunda agrega `ipv4` + `ipv6`

#### Scenario: Validación de parámetros
- **WHEN** se solicita `days=0`, `days=366` o un `network` inválido
- **THEN** se responde 422

#### Scenario: Acceso anónimo
- **WHEN** un cliente sin `X-API-Key` solicita el endpoint
- **THEN** recibe la serie completa

### Requirement: Export bulk de snapshots

`GET /api/v1/stats/snapshots?days=<n>` SHALL devolver `{snapshots: [{date, ...todos_los_contadores, payload}], attribution}` con `payload_json` parseado a objeto, ordenado por fecha ascendente. `days` por defecto 90, máximo 365; valores fuera de rango SHALL devolver 422. El campo `attribution` SHALL incluir el crédito a MaxMind GeoLite2 (el payload contiene los mapas geográficos) y a "bitnod.es (ayeowch/bitnodes crawler)" (el payload contiene `version_dist`, derivado en parte de bitnod.es), igual que el endpoint `/maps`. El endpoint SHALL ser público (sin `X-API-Key` ni token de riesgo): su contenido son los mismos agregados que `/stats/series` y `/stats/series/maps` ya publican punto a punto (`docs/data-policy.md`). La respuesta SHALL llevar la cabecera `Cache-Control: public, max-age=3600` (los datos solo cambian una vez al día, tras el run de ingesta). El contenido SHALL seguir siendo exclusivamente agregados — ninguna dirección ni identificador por nodo.

#### Scenario: Acceso anónimo
- **WHEN** un cliente sin `X-API-Key` solicita el rango por defecto
- **THEN** recibe las filas completas de los últimos 90 días con el payload parseado y el campo `attribution`

#### Scenario: Cap de rango
- **WHEN** se solicita `days=366`
- **THEN** se responde 422

#### Scenario: Cabecera de caché
- **WHEN** se solicita el endpoint
- **THEN** la respuesta incluye exactamente `Cache-Control: public, max-age=3600`

#### Scenario: Atribución geográfica
- **WHEN** se solicita el endpoint
- **THEN** `attribution` contiene el crédito a MaxMind GeoLite2
