## 1. Snapshot: desglose por red y bases coherentes

- [x] 1.1 Añadir `version_dist_by_net` al cómputo en `src/db/snapshot.py`: mismo bucle que `version_dist`, con `COALESCE(network, 'unknown')`, para que la igualdad por construcción se cumpla (clave JSON nueva, sin migración)
- [x] 1.2 Cambiar `asn_top10` y `country_top10` a base de nodos alcanzables **con valor conocido** (`asn_top10` filtra `asn_name IS NOT NULL`; `country_top10` excluye filas sin `geo_country_code` ni `country_code` — ningún mapa contiene la clave `unknown`) y añadir la clave `concentration_base: "reachable"` al payload
- [x] 1.3 Test: la suma por versión de `version_dist_by_net` sobre todas las redes (incluida `unknown`) iguala `version_dist` del mismo día, incluso con un nodo alcanzable con `network` NULL
- [x] 1.4 Test: los mapas de concentración solo cuentan nodos alcanzables con valor conocido, ninguno contiene la clave `unknown`, y el payload incluye `concentration_base: "reachable"`

## 2. API pública: series de mapas

- [x] 2.1 `SnapshotRepository.map_series(name, days, network=None)`: puntos `{date, values}` desde `payload_json`, omitiendo días sin la clave; para `asn_top10`/`country_top10` omite además días sin `concentration_base: "reachable"`; catálogo `SERIES_MAPS = (version_dist, asn_top10, country_top10)`; `network` solo válido con `version_dist` (lee `version_dist_by_net`, incluido el alias `clearnet` = ipv4+ipv6)
- [x] 2.2 Endpoint `GET /api/v1/stats/series/maps` en `src/web/routers/stats.py` (público; `days` default 90 con `Query(ge=1, le=365)`; 400 con lista de mapas si `name` es desconocido; 400 si `network` acompaña a otro mapa; 422 si `network` inválido; campo `attribution` por mapa con la fórmula de la política, p.ej. "bitnod.es (ayeowch/bitnodes crawler)")
- [x] 2.3 Tests API: serie válida ordenada y sin días vacíos, mapa desconocido → 400, `days` fuera de rango → 422, `network` inválido → 422, `network` con `asn_top10` → 400, atribución presente, días sin `concentration_base` omitidos en mapas de concentración, acceso anónimo → 200

## 3. API pública: exposición por CVE

- [x] 3.1 Módulo de derivación (p.ej. `src/db/cve_exposure.py`): por día, recorre `version_dist` (o `version_dist_by_net[network]`) sumando buckets que casan con `affected_versions` vía `CVEMatcher`; denominador = Core alcanzables con versión conocida (sin `unknown`); denominador 0 → `affected_pct: null`; rangos vacíos → `matchable: false` y `points: []`
- [x] 3.2 Endpoint `GET /api/v1/stats/series/cve-exposure` (público; id normalizado a mayúsculas; 404 si el CVE no está en catálogo o es solo-NVD sin `include_nvd_only=true`; `warning` en la respuesta para solo-NVD; `catalog_version` = `max(fetched_at)`; `days`/`network` validados con 422; alias `clearnet`)
- [x] 3.3 Test de paridad: exposición derivada del último snapshot == recuento de `node_vulnerabilities` activas sobre alcanzables, con `now` fijo y la misma ventana en ambos lados (±redondeo)
- [x] 3.4 Test de referencia con `version_dist` y rangos escritos a mano: backport por serie, límite inferior (62861: 28.0–28.2), entrada de versión exacta, versión no parseable — porcentajes exactos esperados
- [x] 3.5 Tests: CVE desconocido → 404; id en minúsculas → normalizado; bucket `unknown` excluido; `network=onion` omite días sin desglose; denominador 0 → `affected_pct: null`; rangos vacíos → `matchable: false` + `points: []`

## 4. Export bulk

- [x] 4.1 `SnapshotRepository.range(days)` con filas completas y `payload_json` parseado
- [x] 4.2 Endpoint `GET /api/v1/stats/snapshots` (público — D5: su contenido ya es público punto a punto; `days` default 90, `Query(ge=1, le=365)`; cabecera `Cache-Control: public, max-age=3600`; campo `attribution` con el crédito a MaxMind GeoLite2)
- [x] 4.3 Tests: acceso anónimo → 200 con filas completas y payload parseado; `days` fuera de rango → 422; cabecera `Cache-Control: public, max-age=3600` exacta; `attribution` con los créditos a MaxMind GeoLite2 y a bitnod.es (ayeowch/bitnodes crawler)

## 5. Frontend: componentes de gráficos

- [ ] 5.1 Componentes SVG en `frontend/components/trends/`: `LineChart` (multi-serie), `StackedAreaChart`, `BarChart`; colores solo vía design tokens (variables CSS), tooltip por hover, huecos sin interpolar, `aria-label` o tabla alternativa por gráfico
- [ ] 5.2 Tipos TypeScript de las respuestas de series en `frontend/lib/` (SeriesOut, MapsOut, CveExposureOut) alineados con los modelos del backend
- [ ] 5.3 Tests de componentes (vitest): escalado con 0/1/N puntos, huecos sin interpolar, estado vacío, `aria-label` presente, cambio de tema (colores desde CSS, no de props hardcoded)

## 6. Frontend: vista `/trends`

- [ ] 6.1 Ruta `frontend/app/trends/` + entrada en TopNav; fetch con SWR de los endpoints de series
- [ ] 6.2 Tarjetas: reparto por red (stacked `net_*`), adopción de versiones (top-N + "other"), alcanzables vs total, % vulnerable + RPC verificado, churn (barras), concentración ASN/país
- [ ] 6.3 Tarjeta de exposición por CVE: selector de CVE del catálogo, línea `affected_pct`, marcador "disclosure" en `published`, tooltip con días desde la divulgación, aviso de inicio de historia (2026-12-05)
- [ ] 6.4 Atribución al pie de las tarjetas geo y de versiones (campo `attribution` de la API)
- [ ] 6.5 Estados por tarjeta: loading, error parcial (el resto carga), vacío con fecha de inicio de historia
- [ ] 6.6 Test de la vista: render con fixtures de series; fallo de una serie no rompe las demás

## 7. Docs y cierre

- [ ] 7.1 `docs/API.md`: documentar los tres endpoints nuevos con sus reglas de acceso, validación y atribución
- [ ] 7.2 `docs/METHODOLOGY.md`: sección de time-to-patch (denominador sin `unknown`, marcador = divulgación y su sesgo, `catalog_version` y recálculo con el catálogo vigente, bases de los mapas de concentración)
- [ ] 7.3 `docs/data-policy.md`: sin enmienda necesaria (el export bulk es público); añadir el endpoint a la lista de datasets que se publican abiertamente
- [ ] 7.4 Verificación end-to-end en local: pipeline de un día → endpoints → `/trends` renderiza; luego despliegue y comprobación en producción de que `version_dist_by_net`, `concentration_base` y la nueva base de concentración aparecen en el snapshot del día
