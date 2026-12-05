## Context

La fase 1 lleva acumulando desde 2026-12-05 una fila diaria en `daily_snapshot` con contadores tipados y un `payload_json` (version_dist sobre alcanzables, asn_top10, country_top10, reachable_delta). El único consumidor es `GET /api/v1/stats/series?metric=…` (público, contadores punto a punto). El frontend no tiene ninguna librería de gráficos ni vista de series; el gate de riesgo ya existe (`is_risk_token` en `src/web/auth.py`, aplicado en el router de nodos). El matcher de CVEs (`src/nvd/matcher.py`, `CveMatcher.matches_for(version)`) y la identidad Core (`src/node_identity.core_version`) son la misma lógica con la que se generó `version_dist`, así que la exposición por CVE es derivable del payload sin tocar la tabla de nodos.

## Goals / Non-Goals

**Goals:**
- Vista `/trends` pública con gráficos de las series agregadas (red, versiones, riesgo, churn, concentración).
- API pública para series de mapas (`version_dist`, `asn_top10`, `country_top10`) y para exposición por CVE a lo largo del tiempo (base del time-to-patch).
- Export bulk de snapshots completos tras risk token, para investigadores.
- Enriquecer el snapshot diario con distribución de versiones **por red** (clearnet/onion/I2P), el corte que resultó ser el diferenciador en la validación contra el censo de bnoc.

**Non-Goals:**
- Serie diaria de Nostr (requiere programar los scans de Nostr; cambio aparte).
- Eventos de cambio de versión por nodo (requiere enmendar `docs/data-policy.md` antes).
- Histórico por IP, zoom/pan interactivo avanzado, dashboards configurables por el usuario.
- Cambios en el esquema relacional (ninguna migración).

## Decisions

### D1: Gráficos SVG propios, sin dependencia nueva

Componentes ligeros en `frontend/components/trends/` (LineChart multi-serie, StackedArea, BarChart) renderizando SVG con los design tokens (variables CSS que ya cambian con `data-theme`). Tooltip simple por hover.

- **Por qué**: las series son simples (líneas temporales y apilados); el proyecto es conservador con dependencias; el sistema de diseño ya resuelve color/tema vía custom properties, y una librería (recharts ~100 kB+) traería su propio theming a pelear con el nuestro.
- **Alternativa considerada**: recharts o visx. Rechazada para esta fase; se reconsidera si aparecen necesidades de interacción (zoom, brushing, brushing ligado entre gráficos).

### D2: Endpoint nuevo para mapas, sin tocar el contrato actual

`GET /api/v1/stats/series/maps?name=version_dist|asn_top10|country_top10&days=N` → `{name, days, points: [{date, values: {key: count}}]}`, público.

- **Por qué**: el endpoint actual devuelve `value: int` tipado; ampliarlo a unión int/mapa rompe el contrato y complica clientes. Un endpoint separado mantiene ambos estables.
- Días sin fila se omiten (igual que el endpoint de contadores); `days` default 90, máx. 365.

### D3: Exposición por CVE derivada en tiempo de petición, no persistida

`GET /api/v1/stats/series/cve-exposure?cve=<id>&days=N` → `{cve, published, source, affected_ranges, points: [{date, affected_pct, reachable_core}]}`. Por cada día: se recorre `version_dist` y se suman los buckets cuya versión casa con `affected_versions` usando `CveMatcher` (misma semántica que el enlazador). Denominador: nodos Core alcanzables **con versión conocida** (se excluye el bucket `unknown`), igual que `scripts/validate_cve_exposure.sh`.

- **Por qué derivar y no persistir**: el catálogo cambia (advisories nuevos, rangos corregidos — ya pasó con el bug del parser de timelines). Si la exposición fuera columnas persistidas, cada corrección exigiría recomputar historia; derivándola de `version_dist` siempre es reproducible y retroactiva.
- Coste: ≤365 filas × ~30 buckets por petición — trivial; sin caché en esta fase.
- La respuesta incluye `published` y la URL del advisory para que el frontend pinte el marcador "advisory publicado" y calcule días-hasta-X%-parcheado en cliente.

### D4: `version_dist` también por red en el payload (sin migración)

El cómputo del snapshot añade `payload_json.version_dist_by_net` (`{network: {version: count}}`) sobre los mismos nodos alcanzables. Al ser JSON sin esquema no requiere migración ni backfill: los días anteriores al deploy simplemente no tienen la clave.

- La API de exposición por CVE gana un parámetro opcional `network=ipv4|ipv6|onion|i2p`; si el día no tiene el desglose, ese punto se omite (el global siempre está).
- El endpoint de mapas acepta `name=version_dist_by_net` con la misma regla.
- **Por qué ahora**: la comparación clearnet/onion/I2P fue la aportación fuerte del análisis del censo; añadir la clave hoy cuesta una consulta GROUP BY y empieza a acumular historia inmediatamente.

### D5: Export bulk tras risk token

`GET /api/v1/stats/snapshots?from=YYYY-MM-DD&to=YYYY-MM-DD` (default últimos 90 días, máx. 365) → `{snapshots: [{date, ...contadores, payload}]}` con `payload_json` parseado. Requiere risk token (`is_risk_token`), mismo patrón que los campos gated de nodos.

- **Por qué gated si son agregados**: la política publica agregados abiertamente punto a punto, pero el volcado bulk de toda la historia en una llamada se reserva a investigadores conocidos (tokens repartidos a mano), coherente con el espíritu de la capa de riesgo sin violar la política: el contenido sigue siendo 100% agregados. Se añade nota explícita en `docs/data-policy.md`.
- 401 sin token válido (no 403), igual que el resto de la superficie gated.

### D6: Vista `/trends` con gráficos por tarjeta

Nueva ruta App Router `frontend/app/trends/`, entrada en el TopNav. Tarjetas: reparto por red (stacked area de `net_*`), adopción de versiones (líneas top-N de `version_dist`, resto "other"), alcanzables vs total, % vulnerable + RPC verificado, churn (barras), concentración (top ASN/país), y exposición por CVE seleccionable (línea con marcador del advisory). Fetch con SWR, estados loading/empty ("history starts 2026-12-05").

## Risks / Trade-offs

- **Drift de buckets de versión** (salen releases nuevos) → el frontend fija el top-N por ventana visible y agrupa el resto en "other"; el backend sirve el mapa crudo sin reinterpretar.
- **Divergencia entre exposición derivada y `node_vulnerabilities`** → test de paridad: para el último snapshot, la exposición derivada debe coincidir (±redondeo) con el recuento de links activos por CVE; misma regresión que cazamos con el censo.
- **Días sin `version_dist_by_net`** → esos puntos se omiten en series con `network=`; la UI indica el inicio de historia del desglose.
- **Decisión D1 puede envejecer mal** si se piden interacciones ricas → los componentes se concentran en un solo directorio para que cambiar el motor de gráficos sea local.
- **Denominador sin `unknown`** puede inflar porcentajes si la cobertura de versión cae → la respuesta incluye `reachable_core` por día para que el consumidor vea el denominador.

## Migration Plan

Sin migración de base de datos. Deploy normal vía `deploy.yml`; el primer `run_ingestion` tras el deploy ya escribe `version_dist_by_net`. Rollback: revert del merge; los endpoints nuevos desaparecen y el snapshot extra queda como clave JSON inerte.

## Open Questions

- ¿Limitamos `cve-exposure` a CVEs con `source` bitcoincore/both, o a todo el catálogo NVD? Propuesta: todo el catálogo (el matcher ya decide qué rangos aplican), revisable si el ruido es alto.
- ¿Top-N fijo (p.ej. 8 versiones) o dinámico por umbral de %? Empezar fijo y simple.
