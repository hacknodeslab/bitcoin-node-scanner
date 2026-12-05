## ADDED Requirements

### Requirement: Distribución de versiones por red en el snapshot

El cómputo del snapshot diario SHALL incluir en `payload_json` la clave `version_dist_by_net`: un mapa `{network: {version: count}}` con la distribución de versiones de la familia Core sobre los nodos alcanzables en la ventana de frescura, desglosada por red (`ipv4`, `ipv6`, `onion`, `i2p`, `cjdns`), usando las mismas reglas de evidencia (`core_version(user_agent, banner)`) que `version_dist`. La clave SHALL añadirse sin migración de esquema; las filas anteriores a su introducción simplemente no la contienen.

#### Scenario: Desglose coherente con el total
- **WHEN** se calcula el snapshot de un día
- **THEN** para cada versión, la suma de `version_dist_by_net` sobre todas las redes es igual a `version_dist` de ese día

#### Scenario: Fila antigua sin la clave
- **WHEN** se lee el payload de una fila anterior a la introducción de `version_dist_by_net`
- **THEN** la clave está ausente y los consumidores tratan el desglose como "sin datos" para ese día, sin error

### Requirement: Exposición por CVE derivable de la serie

Para cualquier CVE presente en `cve_entries` SHALL poder derivarse, para cada día con snapshot, el porcentaje de nodos Core alcanzables cuya versión cae en los rangos afectados del CVE, recorriendo `payload_json.version_dist` con la misma semántica de matching que el enlazador de CVEs (`src/nvd/matcher.py`). El denominador SHALL ser el total de nodos Core alcanzables con versión conocida (el bucket `unknown` se excluye del denominador y del numerador). Con el parámetro de red, la derivación SHALL usar `version_dist_by_net` para esa red y omitir los días sin la clave.

#### Scenario: Paridad con el enlazador
- **WHEN** se deriva la exposición del último snapshot y se compara con el recuento de `node_vulnerabilities` activas para ese CVE sobre nodos alcanzables
- **THEN** ambos porcentajes coinciden salvo redondeo

#### Scenario: Bucket unknown excluido
- **WHEN** un día tiene nodos alcanzables sin versión derivable
- **THEN** esos nodos no cuentan ni en el numerador ni en el denominador de `affected_pct`

#### Scenario: Serie por red con historia parcial
- **WHEN** se deriva la exposición para `network=onion` en un rango que incluye días anteriores a `version_dist_by_net`
- **THEN** los días sin la clave se omiten de la serie y los demás se calculan con el denominador de esa red
