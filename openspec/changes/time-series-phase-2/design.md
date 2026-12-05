## Context

La fase 1 lleva acumulando desde 2026-12-05 una fila diaria en `daily_snapshot` con contadores tipados y un `payload_json` (version_dist sobre alcanzables, asn_top10, country_top10, reachable_delta). El único consumidor es `GET /api/v1/stats/series?metric=…` (público, contadores punto a punto). El frontend no tiene ninguna librería de gráficos ni vista de series; el gate de riesgo ya existe (`is_risk_token` en `src/web/auth.py`, aplicado en el router de nodos). El matcher de CVEs (`src/nvd/matcher.py`, `CVEMatcher.matches_for(version)`) y la identidad Core (`src/node_identity.core_version`) son la misma lógica con la que se generó `version_dist`, así que la exposición por CVE es derivable del payload sin tocar la tabla de nodos.

Limitación importante de contexto: los advisories de Core se publican cuando la última versión afectada llega a fin de vida — el fix suele salir meses o un año antes que la divulgación (62861: fix en octubre 2025, divulgación en noviembre 2026). Como la historia empieza el 2026-12-05, las curvas de time-to-patch solo serán útiles para advisories publicados a partir de esa fecha.

## Goals / Non-Goals

**Goals:**
- Vista `/trends` pública con gráficos de las series agregadas (red, versiones, riesgo, churn, concentración).
- API pública para series de mapas (`version_dist`, `asn_top10`, `country_top10`) y para exposición por CVE a lo largo del tiempo (base del time-to-patch).
- Export bulk público de snapshots completos, para investigadores.
- Enriquecer el snapshot diario con distribución de versiones **por red** (clearnet/onion/I2P), el corte que resultó ser el diferenciador en la validación contra el censo de bnoc.
- Corregir la base de los mapas de concentración: que todo el payload se calcule sobre el mismo conjunto (nodos alcanzables), marcando el cambio de base para no romper la serie.

**Non-Goals:**
- Serie diaria de Nostr (requiere programar los scans de Nostr; cambio aparte).
- Eventos de cambio de versión por nodo (requiere enmendar `docs/data-policy.md` antes).
- Histórico por IP, zoom/pan interactivo avanzado, dashboards configurables por el usuario.
- Anclar el time-to-patch a la fecha de publicación del fix (ver Open Questions).
- Cambios en el esquema relacional (ninguna migración).

## Decisions

### D1: Gráficos SVG propios, sin dependencia nueva

Componentes ligeros en `frontend/components/trends/` (LineChart multi-serie, StackedArea, BarChart) renderizando SVG con los design tokens (variables CSS que ya cambian con `data-theme`).

- **Por qué**: menos dependencias y menos peso de bundle. Las series son simples (líneas temporales y apilados) y ese argumento se sostiene por sí solo.
- **Alternativa considerada**: una librería de gráficos. El theming no sería el problema (recharts acepta `stroke="var(--…)"`); el coste es la dependencia y el peso. Rechazada para esta fase; si aparecen zoom o brushing, se valoran uPlot o visx antes que recharts.
- **Coste asumido**: ejes temporales, ticks, huecos y tooltips hay que construirlos a mano. La spec exige huecos sin interpolar en días sin snapshot y un `aria-label` o tabla alternativa por gráfico (accesibilidad).

### D2: Endpoint nuevo para mapas, sin tocar el contrato actual

`GET /api/v1/stats/series/maps?name=version_dist|asn_top10|country_top10&days=N&network=<net>` → `{name, days, attribution, points: [{date, values: {key: count}}]}`, público.

- **Por qué**: el endpoint de contadores actual devuelve `value: int` tipado; ampliarlo a unión int/mapa rompe el contrato y complica clientes. Un endpoint separado mantiene ambos estables.
- El desglose por red de versiones se sirve como `name=version_dist&network=onion` (el mismo patrón que `cve-exposure`), no como mapa anidado — un único esquema de respuesta.
- `network` solo es válido con `name=version_dist`; con otro mapa → 400. `network` inválido → 422.
- `attribution` lista los créditos obligatorios del mapa pedido, con la fórmula de la política ("bitnod.es (ayeowch/bitnodes crawler)"), ver D7.
- Días sin fila o sin la clave se omiten (igual que el endpoint de contadores); `days` default 90, máx. 365, fuera de rango → 422.

### D3: Exposición por CVE derivada en tiempo de petición, no persistida

`GET /api/v1/stats/series/cve-exposure?cve=<id>&days=N&network=<net>` → `{cve, published, source, advisory_url, affected_ranges, matchable, catalog_version, points: [{date, affected_pct, reachable_core}]}`. Por cada día: se recorre `version_dist` (o `version_dist_by_net[network]`) y se suman los buckets cuya versión casa con `affected_versions` usando `CVEMatcher` (misma semántica que el enlazador). Denominador: nodos Core alcanzables **con versión conocida** (se excluye el bucket `unknown`, que mezcla no-Core como btcd con Core sin versión derivable), igual que `scripts/validate_cve_exposure.sh`.

- **Por qué derivar y no persistir**: el catálogo cambia (advisories nuevos, rangos corregidos — ya pasó con el bug del parser de timelines). Si la exposición fuera columnas persistidas, cada corrección exigiría recomputar historia; derivándola de `version_dist` las correcciones se aplican retroactivamente.
- **Reproducibilidad**: la historia se recalcula con el catálogo vigente, así que la misma petición puede cambiar tras una corrección del catálogo. La respuesta incluye `catalog_version` (`max(cve_entries.fetched_at)`) y esto se documenta en `docs/API.md` y `docs/METHODOLOGY.md`.
- **Catálogo por defecto: advisories.** Por defecto solo CVEs con `source` en (`bitcoincore`, `both`): los rangos solo-NVD tienen formatos erráticos (p.ej. `end_exc: "0.30.0"`). Los CVE solo-NVD se sirven con `include_nvd_only=true` y un campo `warning` en la respuesta.
- **Casos límite**: denominador 0 → punto con `affected_pct: null` (no se omite); rangos vacíos o no parseables → `affected_ranges: []`, `matchable: false`, `points: []` — sin inventar un 0%.
- **Validación**: test de paridad (derivación vs `node_vulnerabilities`, con `now` fijo y la misma ventana en ambos lados) **más** un test de referencia con `version_dist` y rangos escritos a mano que cubran backport por serie, límite inferior (62861: 28.0–28.2), entrada de versión exacta y versión no parseable. La paridad sola no basta: ambos lados usan el mismo matcher, así que un rango mal parseado pasa la paridad igualmente — el backport de 29.1 lo detectó la comparación externa con el censo, no la paridad. `scripts/validate_cve_exposure.sh` queda como comprobación externa periódica.
- Coste: ≤365 filas × ~30 buckets por petición — trivial; sin caché en esta fase.

### D4: `version_dist` por red y bases coherentes en el payload (sin migración)

El cómputo del snapshot añade `payload_json.version_dist_by_net` (`{network: {version: count}}`) sobre los mismos nodos alcanzables, con `COALESCE(network, 'unknown')` y calculado **en el mismo bucle** que `version_dist`, de modo que la suma por versión sobre todas las redes iguala `version_dist` por construcción. Al ser JSON sin esquema no requiere migración ni backfill: los días anteriores al deploy no tienen la clave y los consumidores los tratan como "sin datos" para ese día.

Además, `asn_top10` y `country_top10` pasan a calcularse sobre **nodos alcanzables con valor conocido**: la mayoría de los nodos alcanzables son onion/I2P sin geo ni ASN, y con la consulta actual la clave `unknown` dominaría el mapa. Ningún mapa de concentración contiene la clave `unknown` (`asn_top10` ya filtra `asn_name IS NOT NULL`; `country_top10` excluye filas sin `geo_country_code` ni `country_code`).

**El cambio de base se marca en la serie.** Los snapshots del 2026-12-05 al deploy tienen los mapas de concentración calculados sobre todos los nodos; sin marca, el gráfico mostraría un salto artificial el día del deploy. El payload gana la clave `concentration_base: "reachable"` y la API omite los días sin esa clave en los mapas de concentración (misma regla que para `version_dist_by_net`). Un ASN/país que sale del top-10 deja un **hueco** en la serie, no un cero — se documenta en la spec.

- **Por qué ahora**: la comparación clearnet/onion/I2P fue la aportación fuerte del análisis del censo; añadir la clave hoy cuesta una consulta GROUP BY y empieza a acumular historia inmediatamente.

### D5: Export bulk público

`GET /api/v1/stats/snapshots?days=N` (default 90, máx. 365, fuera de rango → 422) → `{snapshots: [{date, ...contadores, payload}], attribution}` con `payload_json` parseado. Público, con el mismo parámetro `days` que el resto de la API de series y cabecera fija `Cache-Control: public, max-age=3600` (los datos solo cambian una vez al día).

- **Por qué público**: todo su contenido ya es público punto a punto (`/stats/series` y `/stats/series/maps`), así que un gate no protegería nada y contradiría `docs/data-policy.md` ("datasets we publish openly: aggregate time series and counts"). El export es la forma cómoda de descargar el dataset agregado completo — coherente con el relato de "open datasets" del grant. La capa gated para investigadores sigue siendo la per-IP que ya existe (risk token en nodos).
- **Atribución también aquí**: el payload incluye los mapas geográficos, así que la respuesta lleva el campo `attribution` con el crédito a MaxMind GeoLite2 (D7), igual que `/maps`.

### D6: Vista `/trends` con gráficos por tarjeta

Nueva ruta App Router `frontend/app/trends/`, entrada en el TopNav. Tarjetas: reparto por red (stacked area de `net_*`), adopción de versiones (líneas top-N de `version_dist`, resto "other"), alcanzables vs total, % vulnerable + RPC verificado, churn (barras), concentración (top ASN/país), y exposición por CVE seleccionable. Fetch con SWR, estados loading/empty ("history starts 2026-12-05"), atribución visible en las tarjetas que la requieren (D7).

- **El marcador es la divulgación, no el fix.** La tarjeta de exposición pinta el marcador vertical en `published` etiquetado como **"disclosure"**: Core divulga los fallos cuando la última versión afectada llega a fin de vida, a menudo meses después del fix, así que la curva medida desde la divulgación subestima la adopción real. El tooltip de cada punto muestra los días transcurridos desde la divulgación. Las curvas solo serán representativas para advisories publicados a partir del 2026-12-05 (inicio de la historia).

### D7: Atribución obligatoria en vista y API

`docs/data-policy.md` exige citar MaxMind GeoLite2 (CC BY-SA) donde se publiquen agregados geográficos y a bitnod.es en los agregados derivados de él. Los endpoints de mapas y el export bulk incluyen un campo `attribution` con los créditos correspondientes (MaxMind GeoLite2 para `asn_top10`/`country_top10`; "bitnod.es (ayeowch/bitnodes crawler)" y las peer sources para `version_dist`), y la vista `/trends` muestra esa atribución al pie de la tarjeta correspondiente.

## Risks / Trade-offs

- **Drift de buckets de versión** (salen releases nuevos) → el frontend fija el top-N por ventana visible y agrupa el resto en "other"; el backend sirve el mapa crudo sin reinterpretar.
- **La paridad derivación↔`node_vulnerabilities` no detecta rangos mal parseados** (ambos usan el mismo matcher) → test de referencia con fixtures escritos a mano (D3) + validación externa periódica con `validate_cve_exposure.sh`.
- **Días sin `version_dist_by_net` o sin `concentration_base`** → esos puntos se omiten en las series afectadas; la UI indica el inicio de historia de cada desglose.
- **La historia derivada cambia con el catálogo** → `catalog_version` en la respuesta y documentación explícita; un investigador que cite una cifra debe anotar ese campo.
- **Decisión D1 puede envejecer mal** si se piden interacciones ricas → los componentes se concentran en un solo directorio para que cambiar el motor de gráficos sea local (uPlot/visx antes que recharts).
- **Denominador sin `unknown`** puede inflar porcentajes si la cobertura de versión cae → la respuesta incluye `reachable_core` por día para que el consumidor vea el denominador.
- **Time-to-patch medido desde la divulgación** subestima la adopción real (el fix sale antes) → el marcador se etiqueta "disclosure" y la limitación se documenta en METHODOLOGY.md; el anclaje a la fecha del fix queda como mejora futura.

## Migration Plan

Sin migración de base de datos. Deploy normal vía `deploy.yml`; el primer `run_ingestion` tras el deploy ya escribe `version_dist_by_net` y los mapas de concentración con base de alcanzables y clave `concentration_base`. Rollback: revert del merge; los endpoints nuevos desaparecen y las claves JSON extra quedan inertes.

## Open Questions

- **Anclaje del time-to-patch a la fecha del fix**: el parser ya lee las cronologías ("X is released with a fix") pero no guarda las fechas de release (el dataclass `Advisory` solo guarda versiones). Extenderlo para capturar fechas de fix por versión permitiría el marcador correcto; queda para un cambio posterior.
- **Top-N del gráfico de versiones**: fijo (p.ej. 8) o dinámico por umbral de %. Empezar fijo y simple.
