## 1. Snapshot: distribución por red

- [ ] 1.1 Añadir `version_dist_by_net` al cómputo en `src/db/snapshot.py` (GROUP BY red + versión sobre alcanzables, mismas reglas de `core_version`; clave JSON nueva, sin migración)
- [ ] 1.2 Test: la suma por versión de `version_dist_by_net` sobre todas las redes iguala `version_dist` del mismo día
- [ ] 1.3 Test: `compute_snapshot_values` en una DB sin la clave (fila antigua) sigue funcionando

## 2. API pública: series de mapas

- [ ] 2.1 `SnapshotRepository.map_series(name, days)`: puntos `{date, values}` desde `payload_json`, omitiendo días sin la clave; catálogo `SERIES_MAPS = (version_dist, version_dist_by_net, asn_top10, country_top10)`
- [ ] 2.2 Endpoint `GET /api/v1/stats/series/maps` en `src/web/routers/stats.py` (público; `days` default 90, máx. 365; 400 con lista de mapas si `name` es desconocido)
- [ ] 2.3 Tests API: serie válida ordenada y sin días vacíos, mapa desconocido → 400, acceso anónimo → 200

## 3. API pública: exposición por CVE

- [ ] 3.1 Módulo de derivación (p.ej. `src/db/cve_exposure.py`): por día, recorre `version_dist` (o `version_dist_by_net[network]`) sumando buckets que casan con `affected_versions` vía `CveMatcher`; denominador = Core alcanzables con versión conocida (sin `unknown`)
- [ ] 3.2 Endpoint `GET /api/v1/stats/series/cve-exposure` (público; `cve` obligatorio, `days`, `network` opcional; 404 si el CVE no está en catálogo; incluye `published`, `source`, `advisory_url`, `affected_ranges`)
- [ ] 3.3 Test de paridad: exposición derivada del último snapshot == recuento de `node_vulnerabilities` activas sobre alcanzables (±redondeo)
- [ ] 3.4 Tests: CVE desconocido → 404; bucket `unknown` excluido de numerador y denominador; `network=onion` omite días sin desglose

## 4. Export bulk con risk token

- [ ] 4.1 `SnapshotRepository.range(from, to)` con filas completas y `payload_json` parseado
- [ ] 4.2 Endpoint `GET /api/v1/stats/snapshots` gated con `is_risk_token` (401 sin token válido; rango default 90 días, máx. 365)
- [ ] 4.3 Tests: con risk token → 200 con filas completas; sin token / con `WEB_API_KEY` → 401; rango > 365 días → 422 o truncado documentado

## 5. Frontend: componentes de gráficos

- [ ] 5.1 Componentes SVG en `frontend/components/trends/`: `LineChart` (multi-serie), `StackedAreaChart`, `BarChart`; colores solo vía design tokens (variables CSS), tooltip por hover
- [ ] 5.2 Tests de componentes (vitest): escalado con 0/1/N puntos, estado vacío, cambio de tema (los colores salen de CSS, no de props hardcoded)

## 6. Frontend: vista `/trends`

- [ ] 6.1 Ruta `frontend/app/trends/` + entrada en TopNav; fetch con SWR de los endpoints de series
- [ ] 6.2 Tarjetas: reparto por red (stacked `net_*`), adopción de versiones (top-N + "other"), alcanzables vs total, % vulnerable + RPC verificado, churn (barras), concentración ASN/país
- [ ] 6.3 Tarjeta de exposición por CVE: selector de CVE del catálogo, línea `affected_pct`, marcador vertical en `published`
- [ ] 6.4 Estados por tarjeta: loading, error parcial (el resto carga), vacío con fecha de inicio de historia
- [ ] 6.5 Test de la vista: render con fixtures de series; fallo de una serie no rompe las demás

## 7. Docs y cierre

- [ ] 7.1 `docs/API.md`: documentar los tres endpoints nuevos con sus reglas de acceso
- [ ] 7.2 `docs/data-policy.md`: nota de que el export bulk de agregados va tras risk token mientras los agregados punto a punto siguen públicos
- [ ] 7.3 Verificación end-to-end en local: pipeline de un día → endpoints → `/trends` renderiza; luego despliegue y comprobación en producción de que `version_dist_by_net` aparece en el snapshot del día
