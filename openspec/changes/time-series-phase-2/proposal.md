## Why

La fase 1 (`add-aggregated-time-series`, archivada 2026-12-05) acumula una fila agregada por día en `daily_snapshot`, pero nada la consume: no hay visualización ni métrica derivada de investigación. La narrativa de funding promete exactamente esto — curvas de adopción de parches cruzadas con los advisories de Bitcoin Core, concentración de hosting, reparto por red — y cada día de historia acumulada hace las curvas más valiosas. Además, los investigadores necesitan una forma de descargar el dataset agregado completo de una vez; la API pública actual (`/api/v1/stats/series?metric=…`) obliga a una petición por métrica y no expone los mapas del payload (distribución de versiones, top-10 de ASN/país).

## What Changes

- **Nueva vista Trends en el dashboard** (`/trends`): gráficos sobre las series públicas — reparto por red (clearnet/onion/I2P/CJDNS), adopción de versiones de Core, alcanzables vs total, porcentaje vulnerable, RPC verificado, churn, concentración por ASN/país. Solo agregados; pública según `docs/data-policy.md`.
- **Endpoints de series con mapas**: extender la API de series para servir los mapas de `payload_json` a lo largo del tiempo (distribución de versiones, ASN top-10, país top-10), no solo contadores tipados. Públicos — son distribuciones agregadas, del mismo tipo que bitnodes ya publica.
- **Serie de exposición por CVE (time-to-patch)**: `GET /api/v1/stats/series/cve-exposure?cve=<id>` devuelve, por día, el porcentaje de nodos alcanzables de la familia Core cuya versión cae en los rangos afectados del CVE — derivado de `payload_json.version_dist` × `cve_entries.affected_versions` con el mismo matcher que el enlazador de CVEs. Cruzado con la fecha de publicación del advisory da la curva "cuánto tarda la red en parchear". Público (porcentaje agregado, sin datos por IP).
- **Export para investigadores con token**: `GET /api/v1/stats/snapshots?from&to` devuelve las filas diarias completas (todos los contadores + `payload_json`) en una sola respuesta, tras el gate de risk token (`RISK_ACCESS_TOKENS`). Es el dataset bulk que podemos dar a investigadores: más rico que la API pública punto a punto, pero sigue siendo solo agregados.
- **Fuera de alcance** (quedan en la issue #54 para cambios posteriores): serie diaria de % de relays Nostr tras CDN (requiere antes programar los scans de Nostr — hoy `db-import-nostr` es manual); eventos de cambio de versión por nodo (requiere enmendar `docs/data-policy.md` antes de escribir código); monetización L402.

## Capabilities

### New Capabilities
- `series-dashboard`: la vista Trends — renderizado de gráficos, selección de métrica, estados vacío/carga, y la restricción de que toda serie mostrada es un agregado.

### Modified Capabilities
- `aggregated-time-series`: nuevos requisitos para series de mapas del payload, derivación de exposición por CVE y export bulk con gate.
- `web-api`: nuevos requisitos de endpoint (series de mapas, cve-exposure, export de snapshots) con sus reglas de acceso público/gated.

## Impact

- **Backend**: `src/db/repositories/snapshot_repository.py` (consultas de mapas y export), `src/web/routers/stats.py` (endpoints nuevos), derivación de exposición reutilizando `src/nvd/matcher.py` y `src/node_identity.py`. Sin migración de esquema — `payload_json` se guarda desde 2026-12-05, así que las series de mapas y CVE tienen historia desde el primer día.
- **Frontend**: nueva ruta `/trends`, componentes de gráficos, fetching con SWR. El enfoque de gráficos (dependencia nueva vs SVG propio con los design tokens) se decide en `design.md`.
- **Superficie de API**: dos endpoints GET públicos nuevos (agregados) + un GET nuevo tras risk token. Sin cambios en los contratos de endpoints existentes.
- **Docs**: `docs/API.md`, y una nota en `docs/data-policy.md` de que el export bulk de agregados va con token mientras los agregados punto a punto siguen públicos.
