## ADDED Requirements

### Requirement: Distribución de versiones por red en el snapshot

El cómputo del snapshot diario SHALL incluir en `payload_json` la clave `version_dist_by_net`: un mapa `{network: {version: count}}` con la distribución de versiones de la familia Core sobre los nodos alcanzables en la ventana de frescura, desglosada por red (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`), usando las mismas reglas de evidencia (`core_version(user_agent, banner)`) que `version_dist`. Los nodos con `network` NULL SHALL contarse bajo la clave `unknown` (`COALESCE(network, 'unknown')`), y ambas distribuciones SHALL calcularse en el mismo bucle de `compute_snapshot_values`, de modo que la igualdad entre la suma por redes y `version_dist` se cumpla por construcción. La clave SHALL añadirse sin migración de esquema; las filas anteriores a su introducción simplemente no la contienen.

#### Scenario: Desglose coherente con el total
- **WHEN** se calcula el snapshot de un día
- **THEN** para cada versión, la suma de `version_dist_by_net` sobre todas las redes (incluida `unknown`) es igual a `version_dist` de ese día

#### Scenario: Nodo alcanzable sin red
- **WHEN** un nodo alcanzable tiene `network` NULL
- **THEN** se cuenta en el bucket `unknown` de `version_dist_by_net` y la igualdad con `version_dist` se mantiene

#### Scenario: Fila antigua sin la clave
- **WHEN** se lee el payload de una fila anterior a la introducción de `version_dist_by_net`
- **THEN** la clave está ausente y los consumidores tratan el desglose como "sin datos" para ese día, sin error

### Requirement: Mapas de concentración sobre alcanzables, sin unknown y con base marcada

Los mapas `asn_top10` y `country_top10` del payload SHALL calcularse sobre los nodos alcanzables en la ventana de frescura (la misma base que `version_dist`) **y solo con valor conocido**: `asn_top10` filtra `asn_name IS NOT NULL` y `country_top10` excluye las filas sin `geo_country_code` ni `country_code`. Ningún mapa de concentración SHALL contener la clave `unknown` — la mayoría de los nodos alcanzables son onion/I2P sin geo ni ASN, y una clave `unknown` dominaría el mapa sin aportar información.

El payload SHALL incluir además la clave `concentration_base: "reachable"` para marcar el cambio de base: los snapshots anteriores a este cambio tienen los mapas calculados sobre todos los nodos, y los consumidores SHALL omitir los días sin esa clave en las series de concentración (no mostrar un salto artificial el día del cambio).

Un ASN o país que sale del top-10 de un día SHALL dejar un hueco en la serie de ese ASN o país — no un cero — y los consumidores SHALL tratar la ausencia de una clave como "fuera del top-10", nunca como 0 nodos.

#### Scenario: Base coherente con version_dist
- **WHEN** se calcula el snapshot de un día
- **THEN** `asn_top10` y `country_top10` se derivan del mismo conjunto de nodos alcanzables que `version_dist` (sin nodos stale ni nodos conocidos solo por Shodan) y el payload incluye `concentration_base: "reachable"`

#### Scenario: Sin clave unknown
- **WHEN** se inspecciona `asn_top10` o `country_top10` de cualquier snapshot nuevo
- **THEN** ninguno de los dos mapas contiene la clave `unknown`

#### Scenario: Entrada que sale del top-10
- **WHEN** un ASN está en el top-10 del día D y no en el del día D+1
- **THEN** la serie de ese ASN tiene punto en D y ningún punto en D+1

#### Scenario: Días con la base antigua se omiten
- **WHEN** una serie de concentración cubre días anteriores a la introducción de `concentration_base`
- **THEN** esos días no aparecen en la serie

### Requirement: Exposición por CVE derivable de la serie

Para cualquier CVE presente en `cve_entries` SHALL poder derivarse, para cada día con snapshot, el porcentaje de nodos Core alcanzables cuya versión cae en los rangos afectados del CVE, recorriendo `payload_json.version_dist` con la misma semántica de matching que el enlazador de CVEs (`src/nvd/matcher.py`). El denominador SHALL ser el total de nodos Core alcanzables con versión conocida: el bucket `unknown` se excluye del numerador y del denominador (ese bucket mezcla nodos que no son Core, p.ej. btcd, con nodos Core sin versión derivable). Con el parámetro de red, la derivación SHALL usar `version_dist_by_net` para esa red y omitir los días sin la clave.

La derivación SHALL comportarse así en los casos límite: denominador 0 → el punto se devuelve con `affected_pct: null` (no se omite); CVE con `affected_versions` vacío o no parseable → `affected_ranges: []`, `matchable: false` y `points: []`, sin inventar un 0%.

#### Scenario: Paridad con el enlazador
- **WHEN** se deriva la exposición del último snapshot y se compara con el recuento de `node_vulnerabilities` activas para ese CVE sobre nodos alcanzables, con `now` fijo y la misma ventana en ambos lados
- **THEN** ambos porcentajes coinciden salvo redondeo

#### Scenario: Referencia con datos escritos a mano
- **WHEN** se deriva la exposición sobre un `version_dist` y unos rangos fijos que cubren backport por serie, límite inferior (p.ej. 62861: 28.0–28.2), entrada de versión exacta y versión no parseable
- **THEN** los porcentajes resultantes son exactamente los esperados para cada caso

#### Scenario: Denominador cero
- **WHEN** un día (o una red, p.ej. cjdns) no tiene ningún nodo Core alcanzable con versión conocida
- **THEN** el punto de ese día se devuelve con `affected_pct: null` y `reachable_core: 0`

#### Scenario: CVE sin rangos utilizables
- **WHEN** el CVE tiene `affected_versions` vacío o no parseable
- **THEN** la derivación reporta `affected_ranges: []`, `matchable: false` y `points: []`

#### Scenario: Serie por red con historia parcial
- **WHEN** se deriva la exposición para `network=onion` en un rango que incluye días anteriores a `version_dist_by_net`
- **THEN** los días sin la clave se omiten de la serie y los demás se calculan con el denominador de esa red
