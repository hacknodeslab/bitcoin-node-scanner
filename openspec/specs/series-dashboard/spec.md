# series-dashboard Specification

## Purpose

The public /trends view of the Next.js dashboard: hand-rolled SVG charts over the aggregated daily series (network split, version adoption, exposure, concentration, churn, per-CVE time-to-patch), with per-card states, attribution and accessibility. Every rendered series is an aggregate — the view consumes no gated or per-node data.

## Requirements

### Requirement: Vista Trends con gráficos de series

El dashboard SHALL tener una vista `/trends`, accesible desde el TopNav, que renderice gráficos de las series agregadas públicas: reparto por red (área apilada de `net_*`), adopción de versiones de Core (líneas del top-N de `version_dist` con el resto agrupado en "other"), alcanzables vs total, % vulnerable y RPC verificado, churn diario (barras), concentración por ASN y país, y exposición por CVE seleccionable. Los gráficos SHALL ser componentes SVG propios que usen los design tokens (variables CSS), de forma que cambien correctamente entre tema oscuro y claro sin lógica adicional. Cada gráfico SHALL tener un `aria-label` descriptivo o una tabla alternativa con los mismos datos (accesibilidad). Los días sin snapshot SHALL aparecer como huecos en la línea, sin interpolación. Toda serie mostrada SHALL ser un agregado: la vista no consume ningún endpoint gated ni dato por nodo.

#### Scenario: Renderizado con historia
- **WHEN** un visitante abre `/trends` y existen snapshots
- **THEN** ve los gráficos poblados con las series públicas, sin necesidad de API key

#### Scenario: Sin historia suficiente
- **WHEN** una métrica tiene 0 o 1 puntos en el rango
- **THEN** su tarjeta muestra un estado vacío explícito (con la fecha de inicio de la historia, 2026-12-05) en lugar de un gráfico roto

#### Scenario: Días sin snapshot
- **WHEN** una serie tiene días sin fila en el rango mostrado
- **THEN** la línea se corta en esos días (hueco visible), sin interpolar valores

#### Scenario: Cambio de tema
- **WHEN** el usuario alterna entre tema oscuro y claro con `/trends` abierta
- **THEN** los gráficos adoptan la paleta activa sin recargar la página

#### Scenario: Accesibilidad
- **WHEN** un lector de pantalla recorre una tarjeta de gráfico
- **THEN** encuentra un `aria-label` descriptivo o una tabla alternativa con los puntos de la serie

### Requirement: Tarjeta de exposición por CVE con marcador de divulgación

La tarjeta de exposición SHALL permitir elegir un CVE del catálogo y mostrar su serie `affected_pct` con un marcador vertical en la fecha `published` etiquetado como **"disclosure"** (no "fix": Core divulga los fallos después de publicar el parche, y la curva desde la divulgación subestima la adopción real). El tooltip de cada punto SHALL mostrar los días transcurridos desde la divulgación. La tarjeta SHALL indicar que la historia empieza el 2026-12-05 y que las curvas solo son representativas para advisories publicados a partir de esa fecha.

#### Scenario: Marcador y tooltip
- **WHEN** el usuario elige un CVE con advisory y sitúa el cursor sobre un punto de la serie
- **THEN** ve el marcador "disclosure" en `published` y, en el tooltip, los días transcurridos desde esa fecha

### Requirement: Atribución visible en las tarjetas

Las tarjetas que muestran datos geográficos (ASN/país) SHALL incluir el crédito a MaxMind GeoLite2, y las que muestran distribución de versiones SHALL acreditar a bitnod.es y las peer sources, tomando el texto del campo `attribution` de la respuesta de la API.

#### Scenario: Atribución geográfica
- **WHEN** se renderiza la tarjeta de concentración por país
- **THEN** al pie de la tarjeta aparece la atribución a MaxMind GeoLite2

### Requirement: Consistencia de datos de la vista

Los datos de cada tarjeta SHALL obtenerse de los endpoints públicos de series (`/api/v1/stats/series`, `/api/v1/stats/series/maps`, `/api/v1/stats/series/cve-exposure`) vía SWR, con estado de carga por tarjeta y sin bloquear el resto de la vista si una serie falla.

#### Scenario: Fallo parcial
- **WHEN** una petición de serie falla o devuelve error
- **THEN** esa tarjeta muestra estado de error y las demás cargan con normalidad
