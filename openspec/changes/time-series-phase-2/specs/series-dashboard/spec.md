## ADDED Requirements

### Requirement: Vista Trends con gráficos de series

El dashboard SHALL tener una vista `/trends`, accesible desde el TopNav, que renderice gráficos de las series agregadas públicas: reparto por red (área apilada de `net_*`), adopción de versiones de Core (líneas del top-N de `version_dist` con el resto agrupado en "other"), alcanzables vs total, % vulnerable y RPC verificado, churn diario (barras), concentración por ASN y país, y exposición por CVE seleccionable con marcador en la fecha de publicación del advisory. Los gráficos SHALL ser componentes SVG propios que usen los design tokens (variables CSS), de forma que cambien correctamente entre tema oscuro y claro sin lógica adicional. Toda serie mostrada SHALL ser un agregado: la vista no consume ningún endpoint gated ni dato por nodo.

#### Scenario: Renderizado con historia
- **WHEN** un visitante abre `/trends` y existen snapshots
- **THEN** ve los gráficos poblados con las series públicas, sin necesidad de API key

#### Scenario: Sin historia suficiente
- **WHEN** una métrica tiene 0 o 1 puntos en el rango
- **THEN** su tarjeta muestra un estado vacío explícito (con la fecha de inicio de la historia, 2026-12-05) en lugar de un gráfico roto

#### Scenario: Cambio de tema
- **WHEN** el usuario alterna entre tema oscuro y claro con `/trends` abierta
- **THEN** los gráficos adoptan la paleta activa sin recargar la página

#### Scenario: Exposición por CVE seleccionable
- **WHEN** el usuario elige un CVE del catálogo en la tarjeta de exposición
- **THEN** el gráfico muestra la serie `affected_pct` con un marcador vertical en `published` y permite leer los días transcurridos hasta cada nivel de parcheo

### Requirement: Consistencia de datos de la vista

Los datos de cada tarjeta SHALL obtenerse de los endpoints públicos de series (`/api/v1/stats/series`, `/api/v1/stats/series/maps`, `/api/v1/stats/series/cve-exposure`) vía SWR, con estado de carga por tarjeta y sin bloquear el resto de la vista si una serie falla.

#### Scenario: Fallo parcial
- **WHEN** una petición de serie falla o devuelve error
- **THEN** esa tarjeta muestra estado de error y las demás cargan con normalidad
