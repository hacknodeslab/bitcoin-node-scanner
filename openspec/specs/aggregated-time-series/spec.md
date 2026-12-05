# aggregated-time-series Specification

## Purpose
TBD - created by archiving change add-aggregated-time-series. Update Purpose after archive.
## Requirements
### Requirement: Daily aggregate snapshot persistence

El sistema SHALL guardar una fila agregada por día UTC en la tabla `daily_snapshot`, conteniendo los contadores del catálogo: totales de nodos (`nodes_total`, `fresh_7d`, `reachable_48h`), reparto por red (`net_ipv4`, `net_ipv6`, `net_onion`, `net_i2p`, `net_cjdns`), niveles de riesgo (`risk_critical/high/medium/low`), `vulnerable_count`, `rpc_verified_count`, `dev_version_count`, `blocklisted_count`, `churn_new`, y un `payload_json` con los mapas crudos (distribución de versiones de Core sobre nodos alcanzables, ASN top-10, país top-10, delta de alcanzables vs día anterior).

La fila SHALL reflejar el estado de la base de datos al final del run de ingesta del día y SHALL ser idempotente: re-ejecutar el cómputo el mismo día sobrescribe la fila con el estado más reciente.

El registro SHALL contener únicamente agregados: ninguna fila, columna ni entrada del payload puede contener direcciones IP, onion/I2P, ni identificadores por nodo.

#### Scenario: Escritura tras el run diario
- **WHEN** el pipeline de ingesta completa sus stages para el día D
- **THEN** existe exactamente una fila en `daily_snapshot` con `date = D` y los contadores poblados desde el estado final de la base de datos

#### Scenario: Re-ejecución el mismo día
- **WHEN** el cómputo se ejecuta dos veces el mismo día UTC
- **THEN** la segunda ejecución sobrescribe la fila de ese día sin duplicados ni errores

#### Scenario: Sin datos por nodo
- **WHEN** se inspecciona cualquier fila de `daily_snapshot`
- **THEN** no contiene direcciones ni identificadores de nodos individuales, solo conteos y mapas agregados

### Requirement: Snapshot computable para una fecha pasada (backfill)

El sistema SHALL poder recomputar la fila de una fecha pasada a partir de una base de datos de backup (`db-snapshot --date <fecha> --from-db <path>`) usando la misma función de cómputo, y SHALL poder reconstruir todas las fechas disponibles en un directorio de backups (`db-snapshot --backfill <dir>`) insertando solo las fechas ausentes, sin sobrescribir filas existentes.

#### Scenario: Backfill aditivo
- **WHEN** se ejecuta `db-snapshot --backfill backups/` y alguna fecha ya existe en `daily_snapshot`
- **THEN** esa fecha se omite y las fechas nuevas se insertan abiertas en modo solo-lectura sobre el backup

#### Scenario: Backup ilegible
- **WHEN** un fichero de backup no abre o no tiene esquema compatible
- **THEN** se reporta el error para ese fichero y el backfill continúa con el resto

### Requirement: Distribución de versiones para curvas de adopción

El payload SHALL incluir la distribución de versiones de Bitcoin Core (`core_version(user_agent, banner)`, mismas reglas de evidencia que la clasificación) calculada sobre los nodos alcanzables en la ventana de frescura, con bucket explícito `unknown` para los sin versión derivable. Esto SHALL permitir derivar, para cualquier `cve_entries` (NVD o bitcoincore), el porcentaje de red alcanzable parcheada por día.

#### Scenario: Distribución solo sobre alcanzables
- **WHEN** se calcula el payload de un día
- **THEN** la distribución de versiones cuenta únicamente nodos alcanzables en la ventana y suma `net_*` coherentemente con `reachable_48h`

#### Scenario: Adopción de parche derivable
- **WHEN** existe una serie de días con distribución y un advisory con `published_at`
- **THEN** puede computarse para cada día posterior al advisory el porcentaje de nodos alcanzables en versiones no afectadas

### Requirement: Public aggregated series API

El sistema SHALL exponer `GET /api/v1/stats/series?metric=<name>&days=<n>` público (sin API key ni token de riesgo), donde `metric` se valida contra el catálogo de métricas tipadas y `days` por defecto es 90 con máximo 365. La respuesta SHALL ser `{metric, days, points: [{date, value}]}` ordenada por fecha ascendente. Métricas desconocidas SHALL devolver 400 con la lista de métricas disponibles. El endpoint SHALL devolver solo agregados, por lo que queda fuera del gating de per-IP.

#### Scenario: Serie de una métrica válida
- **WHEN** se solicita `metric=net_onion&days=30`
- **THEN** se devuelven hasta 30 puntos `{date, value}` ordenados por fecha, omitiendo días sin fila

#### Scenario: Métrica desconocida
- **WHEN** se solicita `metric=foo`
- **THEN** se responde 400 con el listado de métricas del catálogo

#### Scenario: Acceso anónimo
- **WHEN** un cliente sin `X-API-Key` solicita el endpoint
- **THEN** recibe la serie completa (los agregados son públicos por data-policy)

